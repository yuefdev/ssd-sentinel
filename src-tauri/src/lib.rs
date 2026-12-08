pub mod cli;
pub mod core;
pub mod cow_fs;
pub mod dev_workspace;
pub mod exporter;
pub mod forensics;
pub mod i18n;
#[cfg(target_os = "linux")]
pub mod io_linux;
pub mod jobs;
#[cfg(target_os = "linux")]
pub mod linux_priv;
#[cfg(target_os = "linux")]
pub mod linux_udisks;
pub mod media_repair;
pub mod model;
pub mod monitor;
pub mod nvme_ioctl;
pub mod optimize;
pub mod paths;
pub mod platform;
#[cfg(target_os = "linux")]
pub mod platform_linux;
pub mod process;
pub mod recovery;
pub mod report;
pub mod space_map;
pub mod store;
pub mod surface_heal;
pub mod surface_triage;
pub mod tiering;
pub mod usb_bridge;

#[cfg(all(target_os = "linux", feature = "native-gui"))]
pub mod native_gui;

#[cfg(feature = "desktop")]
pub mod desktop;
