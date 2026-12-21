#include "ksu.h"
#include "linux/cred.h"
#include "linux/namei.h"
#include "util.h"
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "policy/allowlist.h"
#include "manager/apk_sign.h"
#include "compat/kernel_compat.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "manager/throne_tracker.h"

static DEFINE_MUTEX(throne_tracker_mutex);

uid_t ksu_manager_appid = KSU_INVALID_APPID;

#define DATA_PATH_LEN 384 // 384 is enough for /data/app/<package>/base.apk

static char cached_manager_apk_path[DATA_PATH_LEN];
static char manager_pkg[KSU_MAX_PACKAGE_NAME];

#define SYSTEM_PACKAGES_LIST_PATH "/data/system/packages.list"

struct uid_data {
	struct list_head list;
	u32 uid;
	char package[KSU_MAX_PACKAGE_NAME];
};

static void crown_manager(const char *apk, struct list_head *uid_data)
{
	struct list_head *list = (struct list_head *)uid_data;
	struct uid_data *np;
	const char *target_pkg;

#ifdef KSU_MANAGER_PACKAGE
	target_pkg = KSU_MANAGER_PACKAGE;
#else
	char pkg[KSU_MAX_PACKAGE_NAME];
	char dir_path[DATA_PATH_LEN];
	char *last_slash;

	strscpy(dir_path, apk, sizeof(dir_path));
	last_slash = strrchr(dir_path, '/');
	if (last_slash)
		*last_slash = '\0'; // strip /base.apk

	if (get_pkg_from_apk_dir_path(pkg, dir_path) < 0) {
		pr_err("Failed to get package name from apk dir path: %s\n", dir_path);
		return;
	}
	pr_info("manager pkg: %s\n", pkg);
	target_pkg = pkg;
#endif

	list_for_each_entry (np, list, list) {
		if (strncmp(np->package, target_pkg, KSU_MAX_PACKAGE_NAME) == 0) {
			pr_info("Crowning manager: %s(uid=%d)\n", target_pkg, np->uid);
			strscpy(manager_pkg, target_pkg, sizeof(manager_pkg));
			ksu_set_manager_appid(np->uid);
			break;
		}
	}
}

struct data_path {
	char dirpath[DATA_PATH_LEN];
	int depth;
	struct list_head list;
};

struct apk_path_hash {
	unsigned int hash;
	bool exists;
	struct list_head list;
};

static struct list_head apk_path_hash_list = LIST_HEAD_INIT(apk_path_hash_list);

struct my_dir_context {
	struct dir_context ctx;
	struct list_head *data_path_list;
	char *parent_dir;
	void *private_data;
	int depth;
};

// https://docs.kernel.org/filesystems/porting.html
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define FILLDIR_RETURN_TYPE bool
#define FILLDIR_ACTOR_CONTINUE true
#define FILLDIR_ACTOR_STOP false
#else
#define FILLDIR_RETURN_TYPE int
#define FILLDIR_ACTOR_CONTINUE 0
#define FILLDIR_ACTOR_STOP -EINVAL
#endif

static bool maybe_manager_apk_dir(const char *path)
{
#ifdef KSU_MANAGER_PACKAGE
	_Static_assert(sizeof(KSU_MANAGER_PACKAGE) < KSU_MAX_PACKAGE_NAME, "KSU_MANAGER_PACKAGE too long!");
	char pkg[KSU_MAX_PACKAGE_NAME];
	if (get_pkg_from_apk_dir_path(pkg, path) < 0) {
		pr_err("Failed to get package name from apk dir path: %s\n", path);
		return false;
	}

	// pkg is `<real package>`
	return strncmp(pkg, KSU_MANAGER_PACKAGE, sizeof(KSU_MANAGER_PACKAGE)) == 0;
#else
	return true;
#endif
}

FILLDIR_RETURN_TYPE my_actor(struct dir_context *ctx, const char *name,
							int namelen, loff_t off, u64 ino,
							unsigned int d_type)
{
	struct my_dir_context *my_ctx =
		container_of(ctx, struct my_dir_context, ctx);
	char dirpath[DATA_PATH_LEN];

	if (!strncmp(name, "..", namelen) || !strncmp(name, ".", namelen))
		return FILLDIR_ACTOR_CONTINUE; // Skip "." and ".."

	if (d_type == DT_DIR && namelen >= 8 && !strncmp(name, "vmdl", 4) &&
		!strncmp(name + namelen - 4, ".tmp", 4)) {
		pr_info("Skipping directory: %.*s\n", namelen, name);
		return FILLDIR_ACTOR_CONTINUE; // Skip staging package
	}

	if (snprintf(dirpath, DATA_PATH_LEN, "%s/%.*s", my_ctx->parent_dir, namelen,
				name) >= DATA_PATH_LEN) {
		pr_err("Path too long: %s/%.*s\n", my_ctx->parent_dir, namelen, name);
		return FILLDIR_ACTOR_CONTINUE;
	}

	if (d_type == DT_DIR && my_ctx->depth > 0) {
		struct data_path *data = kzalloc(sizeof(struct data_path), GFP_KERNEL);

		if (!data) {
			pr_err("Failed to allocate memory for %s\n", dirpath);
			return FILLDIR_ACTOR_CONTINUE;
		}

		strscpy(data->dirpath, dirpath, DATA_PATH_LEN);
		data->depth = my_ctx->depth - 1;
		list_add_tail(&data->list, my_ctx->data_path_list);
	} else {
		if ((namelen == 8) && (strncmp(name, "base.apk", namelen) == 0)) {
			if (maybe_manager_apk_dir(my_ctx->parent_dir)) {
				snprintf((char *)my_ctx->private_data, DATA_PATH_LEN, "%s/%.*s", my_ctx->parent_dir, namelen, name);
			}
			return FILLDIR_ACTOR_STOP;
		}
	}

	return FILLDIR_ACTOR_CONTINUE;
}

static void search_manager(const char *path, int depth, struct list_head *uid_data,
			   bool *missing_key)
{
	int i, stop = 0;
	struct list_head data_path_list;
	INIT_LIST_HEAD(&data_path_list);
	unsigned long data_app_magic = 0;

	// Initialize APK cache list
	struct apk_path_hash *pos, *n;
	list_for_each_entry (pos, &apk_path_hash_list, list) {
		pos->exists = false;
	}

	// First depth
	struct data_path data;
	strscpy(data.dirpath, path, DATA_PATH_LEN);
	data.depth = depth;
	list_add_tail(&data.list, &data_path_list);

	char candidate_path[DATA_PATH_LEN];
	candidate_path[0] = 0;

	for (i = depth; i >= 0; i--) {
		struct data_path *pos, *n;

		list_for_each_entry_safe (pos, n, &data_path_list, list) {
			if (stop)
				goto skip_iterate;

			struct my_dir_context ctx = { .ctx.actor = my_actor,
										.data_path_list = &data_path_list,
										.parent_dir = pos->dirpath,
										.private_data = candidate_path,
										.depth = pos->depth };
			struct file *file = ksu_filp_open_nonotify(pos->dirpath, O_RDONLY | O_NOFOLLOW | O_NOATIME);
			if (IS_ERR(file)) {
				pr_err("Failed to open directory: %s, err: %ld\n",
					pos->dirpath, PTR_ERR(file));
				goto skip_iterate;
			}

			// grab magic on first folder, which is /data/app
			if (!data_app_magic) {
				if (file->f_inode->i_sb->s_magic) {
					data_app_magic = file->f_inode->i_sb->s_magic;
					pr_info("%s: dir: %s got magic! 0x%lx\n", __func__,
							pos->dirpath, data_app_magic);
				} else {
					filp_close(file, NULL);
					goto skip_iterate;
				}
			}

			if (file->f_inode->i_sb->s_magic != data_app_magic) {
				pr_info("%s: skip: %s magic: 0x%lx expected: 0x%lx\n",
						__func__, pos->dirpath,
						file->f_inode->i_sb->s_magic, data_app_magic);
				filp_close(file, NULL);
				goto skip_iterate;
			}

			candidate_path[0] = 0;
			iterate_dir(file, &ctx.ctx);
			filp_close(file, NULL);

			if (!candidate_path[0])
				goto skip_iterate;

			bool is_manager = is_manager_apk(candidate_path, missing_key);
			pr_info("Found manager base.apk at path: %s, is_manager: %d\n", candidate_path, is_manager);

			if (unlikely(!is_manager))
				goto skip_iterate;

			stop = 1;
			crown_manager(candidate_path, uid_data);
			/* Never cache an unverified or unreadable candidate. */
			if (ksu_is_manager_appid_valid())
				strscpy(cached_manager_apk_path, candidate_path,
					sizeof(cached_manager_apk_path));

		skip_iterate:
			list_del(&pos->list);
			if (pos != &data)
				kfree(pos);
		}
	}

	// Remove stale cached APK entries
	list_for_each_entry_safe (pos, n, &apk_path_hash_list, list) {
		if (!pos->exists) {
			list_del(&pos->list);
			kfree(pos);
		}
	}
}

static bool is_uid_exist(uid_t uid, char *package, void *data)
{
	struct list_head *list = (struct list_head *)data;
	struct uid_data *np;

	bool exist = false;
	list_for_each_entry (np, list, list) {
		if (np->uid == uid % PER_USER_RANGE &&
			strncmp(np->package, package, KSU_MAX_PACKAGE_NAME) == 0) {
			exist = true;
			break;
		}
	}
	return exist;
}

/* Protected by throne_tracker_mutex. Limit background scans per boot. */
static const unsigned int retry_seconds[] = { 12, 30, 60 };
static unsigned int retries_queued;
static bool retry_needed;
static bool tracker_stopping;
static void retry_manager(struct work_struct *work);
static DECLARE_DELAYED_WORK(manager_retry, retry_manager);

static void update_retry(bool missing_key)
{
	retry_needed = missing_key && !ksu_is_manager_appid_valid();
	if (!retry_needed || tracker_stopping ||
	    retries_queued >= ARRAY_SIZE(retry_seconds))
		return;

	if (schedule_delayed_work(&manager_retry, retry_seconds[retries_queued] * HZ)) {
		pr_notice("Manager ENOKEY retry %u queued in %us\n",
			  retries_queued + 1, retry_seconds[retries_queued]);
		retries_queued++;
	}
}

/*
 * On Ocean the Android package writer has a live FBE session. Only its
 * deferred packages.list callback can opt into this read context. Never
 * retain a pointer to the writer or its creds for background work.
 */
static bool use_package_writer(bool event, bool retry, bool prune_only)
{
#if defined(CONFIG_KEYS) && LINUX_VERSION_CODE < KERNEL_VERSION(4, 10, 0)
	return event && !retry && !prune_only && !ksu_is_manager_appid_valid() &&
	       current->mm && !(current->flags & (PF_KTHREAD | PF_EXITING)) &&
	       current_uid().val == 1000 && current_fsuid().val == 1000 &&
	       current_cred()->session_keyring != NULL;
#else
	return false;
#endif
}

static void track_packages(bool prune_only, bool retry, bool event)
{
	bool missing_key = false;
	bool writer;
	const struct cred *old_cred = NULL;

	mutex_lock(&throne_tracker_mutex);
	if (tracker_stopping || (retry && (!retry_needed || ksu_is_manager_appid_valid()))) {
		mutex_unlock(&throne_tracker_mutex);
		return;
	}
	if (retry) {
		retry_needed = false;
		pr_notice("Manager retry %u starting\n", retries_queued);
	}
	writer = use_package_writer(event, retry, prune_only);
	if (event && !ksu_is_manager_appid_valid())
		pr_info("ocean-discovery package_event writer=%d\n", writer);
	if (!writer)
		old_cred = override_creds(ksu_cred);
	struct file *fp = filp_open(SYSTEM_PACKAGES_LIST_PATH, O_RDONLY, 0);
	if (IS_ERR(fp)) {
		pr_err("%s: open " SYSTEM_PACKAGES_LIST_PATH " failed: %ld\n", __func__,
			PTR_ERR(fp));
		goto out_revert_cred;
	}

	struct list_head uid_list;
	INIT_LIST_HEAD(&uid_list);

	char chr = 0;
	loff_t pos = 0;
	loff_t line_start = 0;
	char buf[KSU_MAX_PACKAGE_NAME];
	for (;;) {
		ssize_t count = ksu_kernel_read_compat(fp, &chr, sizeof(chr), &pos);
		if (count != sizeof(chr))
			break;
		if (chr != '\n')
			continue;

		count = ksu_kernel_read_compat(fp, buf, sizeof(buf) - 1, &line_start);
		if (count <= 0) {
			break;
		}
		buf[count] = '\0';

		struct uid_data *data = kzalloc(sizeof(struct uid_data), GFP_KERNEL);
		if (!data) {
			filp_close(fp, 0);
			goto out;
		}

		char *tmp = buf;
		const char *delim = " ";
		char *package = strsep(&tmp, delim);
		char *uid = strsep(&tmp, delim);
		if (!uid || !package) {
			kfree(data);
			pr_err("update_uid: package or uid is NULL!\n");
			break;
		}

		u32 res;
		if (kstrtou32(uid, 10, &res)) {
			kfree(data);
			pr_err("update_uid: uid parse err\n");
			break;
		}
		data->uid = res;
		strscpy(data->package, package, sizeof(data->package));
		list_add_tail(&data->list, &uid_list);
		// reset line start
		line_start = pos;
	}
	filp_close(fp, 0);

	// now update uid list
	struct uid_data *np;
	struct uid_data *n;

	if (prune_only)
		goto prune;

	// first, check if manager_uid exist!
	uid_t manager_package_uid = KSU_INVALID_APPID;
	bool need_rescan = false;
	list_for_each_entry (np, &uid_list, list) {
#ifdef KSU_MANAGER_PACKAGE
		if (strcmp(np->package, KSU_MANAGER_PACKAGE) == 0) {
			manager_package_uid = np->uid;
			break;
		}
#else
		if (manager_pkg[0] && !strncmp(np->package, manager_pkg, KSU_MAX_PACKAGE_NAME)) {
			manager_package_uid = np->uid;
			break;
		}
#endif
	}

	if (manager_package_uid == KSU_INVALID_APPID) {
		cached_manager_apk_path[0] = 0;
		if (ksu_is_manager_appid_valid()) {
			pr_info("manager is uninstalled, invalidate it!\n");
			ksu_invalidate_manager_uid();
			goto prune;
		}
#ifndef KSU_MANAGER_PACKAGE
		// Unpinned: package name unknown; rescan to find it
		need_rescan = true;
#endif
	} else {
		if (!ksu_is_manager_appid_valid()) {
			need_rescan = true;
		} else if (unlikely(np->uid != ksu_get_manager_appid())) {
			// this should not happen in normal android system
			pr_info("manager uid changed, invalidate it!\n");
			cached_manager_apk_path[0] = 0;
			ksu_invalidate_manager_uid();
			need_rescan = true;
		} else {
			// uid unchanged, skip
			pr_info("manager uid unchanged, skip search!\n");
		}
	}

	if (need_rescan) {
		// If the apk path still exists, the verification result won't be changed
		if (cached_manager_apk_path[0]) {
			struct path p;
			int ret = kern_path(cached_manager_apk_path, 0, &p);
			if (ret == 0) {
				// skip search
				pr_info("manager apk path unchanged, skip search!\n");
				path_put(&p);
				goto prune;
			} else if (ret != -ENOENT) {
				pr_err("stat cached manager path failed: %d (path=%s)\n", ret, cached_manager_apk_path);
			}
		}
#ifdef KSU_MANAGER_PACKAGE
		pr_info("Searching manager " KSU_MANAGER_PACKAGE "...\n");
#else
		pr_info("Searching manager...\n");
#endif
		search_manager("/data/app", 2, &uid_list, &missing_key);
		if (event)
			pr_info("ocean-discovery writer=%d verified=%d missing_key=%d\n",
				writer, ksu_is_manager_appid_valid(), missing_key);
		if (retry)
			pr_notice("Manager retry %u verified=%d missing_key=%d\n",
				  retries_queued, ksu_is_manager_appid_valid(), missing_key);
		update_retry(missing_key);
		pr_info("Search manager finished\n");
	}

prune:
	/* A background discovery retry must not prune authorization records. */
	if (!retry)
		ksu_prune_allowlist(is_uid_exist, &uid_list);
out:
	// free uid_list
	list_for_each_entry_safe (np, n, &uid_list, list) {
		list_del(&np->list);
		kfree(np);
	}
out_revert_cred:
	if (old_cred)
		revert_creds(old_cred);
	mutex_unlock(&throne_tracker_mutex);
}

void track_throne(bool prune_only)
{
	track_packages(prune_only, false, false);
}

void track_package_event(void)
{
	track_packages(false, false, true);
}

static void retry_manager(struct work_struct *work)
{
	track_packages(false, true, false);
}

void __init ksu_throne_tracker_init()
{
	struct apk_path_hash *pos, *n;

	list_for_each_entry_safe (pos, n, &apk_path_hash_list, list) {
		list_del(&pos->list);
		kfree(pos);
	}
}

void __exit ksu_throne_tracker_exit()
{
	mutex_lock(&throne_tracker_mutex);
	tracker_stopping = true;
	mutex_unlock(&throne_tracker_mutex);
	cancel_delayed_work_sync(&manager_retry);
}