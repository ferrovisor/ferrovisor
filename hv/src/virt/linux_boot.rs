//! Linux boot construction shared by the scenarios, the management VM launcher and the
//! `VM_START` hypercall: command line assembly and kernel/initramfs loading.
#![warn(clippy::arithmetic_side_effects)]

use alloc::string::String;
use alloc::vec::Vec;

use fv_boot::linux::{self, BootConfig, BootError};
use fv_vmx::guest_setup::Layout;

use crate::boot_cfg::{CONSOLE_HVC, CONSOLE_UART, LINUX_CMDLINE};
use crate::vm::Vm;

/// Loading kernel and initramfs into the VM failed.
pub struct LinuxBootError(pub BootError);

impl core::fmt::Debug for LinuxBootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

/// Kernel command line: common base, console, virtio-mmio devices, then `extra`.
/// The management VM sees a (virtual) PCI bus through the legacy 0xCF8/0xCFC ports.
pub fn cmdline(vm: &Vm, uart_console: bool, mgmt: bool, extra: &str) -> String {
    let console = if uart_console {
        CONSOLE_UART
    } else {
        CONSOLE_HVC
    };
    let base = if mgmt {
        LINUX_CMDLINE.replace("pci=off", "pci=conf1")
    } else {
        String::from(LINUX_CMDLINE)
    };
    alloc::format!("{base} {console}{} {extra}", vm.virtio_cmdline())
}

/// Load `kernel` and `initramfs` into the VM's RAM and return its boot state.
pub fn load(
    vm: &Vm,
    kernel: &[u8],
    initramfs: &[u8],
    ram_bytes: u64,
    vcpus: usize,
    cmdline: &str,
) -> Result<Layout, LinuxBootError> {
    let ids: Vec<u8> = (0..vcpus as u8).collect();
    let regions = vm.ram_map.regions();
    let bc = BootConfig {
        ram: &regions,
        cmdline,
        apic_ids: &ids,
        ioapic_id: vcpus as u8,
        ioapic_addr: 0xFEC0_0000,
        lapic_addr: 0xFEE0_0000,
    };
    let mut ram = vm.ram();
    let st = linux::load(&mut ram, kernel, initramfs, &bc).map_err(LinuxBootError)?;
    log::info!(
        "vm{}: kernel loaded at {:#x}, entry {:#x}, initrd {:#x}+{}, {vcpus} vCPU(s), {} MiB",
        vm.id,
        st.kernel_load,
        st.rip,
        st.initrd.0,
        st.initrd.1,
        ram_bytes >> 20
    );
    Ok(Layout {
        cr3: st.cr3,
        gdt_base: st.gdt_base,
        gdt_limit: st.gdt_limit,
        entry: st.rip,
        stack_top: 0x9000,
        cs: st.cs,
        ds: st.ds,
        rsi: st.rsi,
    })
}
