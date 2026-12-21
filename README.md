# IzumiSU

Project Izumi's Android 11 driver for Fenrir 4.9 on Motorola Ocean. Derived from [KernelSU-Next legacy](https://github.com/KernelSU-Next/KernelSU-Next) at e5f5ec998de88b9fc43c62cff8f7ae12d3f4800a. See LICENSE and the upstream file headers.

The Ocean manifest checks out this repository at kernel/motorola/sdm632/KernelSU-Next. Fenrir supplies the integration and enables the driver in ocean_defconfig. No setup script or network access is required at compile time.

The izumisu-ocean-33341 tag records the tested driver before the reproducible build metadata change. The Android 11 checkpoint uses upstream Manager 33760. A separately signed Manager requires a coordinated trust and app migration.

Global SELinux enforcement remains active. The privileged ksu domain is permissive. Only install trusted modules. The Ocean changes include legacy kernel API compatibility, grant persistence, Manager discovery and Binder communication. Hardware validation applies to Ocean with Izumi, not to other devices.
