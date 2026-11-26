### AnyKernel3 Ramdisk Mod Script
## osm0sis @ xda-developers
## TB323FU port: Droidspaces kernel (SYSVIPC / IPC_NS / PID_NS / USER_NS ...)

### AnyKernel setup
# global properties
properties() { '
kernel.string=Droidspaces kernel for Lenovo Legion Y700 5th Gen (TB323FU)
do.devicecheck=1
do.modules=0
do.systemless=0
do.cleanup=1
do.cleanuponabort=0
device.name1=TB323FU
device.name2=Lenovo Legion Y700 5th Gen
device.name3=
device.name4=
device.name5=
supported.versions=
supported.patchlevels=
supported.vendorpatchlevels=
'; } # end properties

### AnyKernel install
## boot files attributes
boot_attributes() {
set_perm_recursive 0 0 755 644 $RAMDISK/*;
set_perm_recursive 0 0 750 750 $RAMDISK/init* $RAMDISK/sbin;
} # end attributes

# boot shell variables
# This is a GKI device: the kernel lives in `boot` (a v4 image with
# ramdisk_size == 0) and the generic ramdisk lives in `init_boot`. The kernel
# therefore has to go to boot, never to init_boot.
BLOCK=/dev/block/by-name/boot;
IS_SLOT_DEVICE=1;
RAMDISK_COMPRESSION=auto;
# Do NOT touch vbmeta: this device reports verifiedbootstate=green with an
# OEM-signed chained vbmeta, and rewriting it (AnyKernel3's "auto" default)
# produces a vbmeta whose signature no longer verifies, which first-stage init
# rejects with ERROR_PUBLIC_KEY_REJECTED -> bootloop.
PATCH_VBMETA_FLAG=none;

# import functions/variables and setup patching - see for reference (DO NOT REMOVE)
. tools/ak3-core.sh;

# boot install
dump_boot;
write_boot;
## end boot install
