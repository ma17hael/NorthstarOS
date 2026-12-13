use core::arch::asm;
use core::mem::size_of;
use core::{ptr, slice};

use crate::uefi::types::EfiStatus;

const EFI_LOAD_ERROR: EfiStatus = (1usize << (usize::BITS - 1)) | 1;
const PAGE_SIZE: usize = 4096;

pub(crate) const DESCRIPTOR_PAGES: usize = 2;
pub(crate) const GDT_VIRTUAL_BASE: u64 = 0xFFFF_8000_0009_0000;
pub(crate) const IDT_VIRTUAL_BASE: u64 = GDT_VIRTUAL_BASE + 4096;

const IDT_ENTRIES: usize = 256;
const KERNEL_CODE_SELECTOR: u16 = 0x08;
const GDTR_OFFSET: usize = 0x20;
const IDTR_OFFSET: usize = 0x30;
const GDT: [u64; 3] = [
    0x0000_0000_0000_0000,
    0x00AF_9B00_0000_FFFF,
    0x00CF_9300_0000_FFFF,
];

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct IdtGate {
    offset_low: u16,
    selector: u16,
    ist: u8,
    attributes: u8,
    offset_middle: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtGate {
    fn new(handler: u64) -> Self {
        Self {
            offset_low: handler as u16,
            selector: KERNEL_CODE_SELECTOR,
            ist: 0,
            // Present, Ring 0, Interrupt Gate.
            attributes: 0x8E,

            offset_middle: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }
}

const _: () = {
    assert!(size_of::<IdtGate>() == 16);
    assert!(size_of::<IdtGate>() * IDT_ENTRIES == PAGE_SIZE);
};

pub(crate) struct DescriptorTables {
    pub gdt_physical: u64,
    pub idt_physical: u64,

    pub gdtr_physical: u64,
    pub idtr_physical: u64,

    pub fault_handler: u64,
}
// Format utilie par LGDT et LIDT en mode 64 bits :
// 2 octets de limite et 8 octets d'adresse.
fn table_pointer(base: u64, limit: u16) -> [u8; 10] {
    let mut bytes = [0u8; 10];

    bytes[..2].copy_from_slice(&limit.to_le_bytes());
    bytes[2..].copy_from_slice(&base.to_le_bytes());

    bytes
}
/// Initialise les tables de descripteurs.
///
/// # Safety
///
/// physical_base doit designer deux pages contigues,
/// reservees et accessible en lecture/ecriture.
/// Ces pages ne doivent pas contenir de tables actives.
pub(crate) unsafe fn prepare(
    physical_base: u64,
    fault_handler: u64,
) -> Result<DescriptorTables, EfiStatus> {
    if physical_base == 0 || !physical_base.is_multiple_of(PAGE_SIZE as u64) || fault_handler == 0 {
        return Err(EFI_LOAD_ERROR);
    }

    let address = usize::try_from(physical_base).map_err(|_| EFI_LOAD_ERROR)?;

    address
        .checked_add(DESCRIPTOR_PAGES * PAGE_SIZE)
        .ok_or(EFI_LOAD_ERROR)?;

    let gdt_physical = physical_base;
    let idt_physical = physical_base
        .checked_add(PAGE_SIZE as u64)
        .ok_or(EFI_LOAD_ERROR)?;

    let gdtr_physical = physical_base + GDTR_OFFSET as u64;
    let idtr_physical = physical_base + IDTR_OFFSET as u64;

    // Initialiser les deux pages
    unsafe {
        ptr::write_bytes(address as *mut u8, 0, DESCRIPTOR_PAGES * PAGE_SIZE);
    }
    // Installer GDT.
    let gdt = unsafe { slice::from_raw_parts_mut(address as *mut u64, GDT.len()) };
    gdt.copy_from_slice(&GDT);

    if gdt.iter().copied().ne(GDT) {
        return Err(EFI_LOAD_ERROR);
    }

    let idt =
        unsafe { slice::from_raw_parts_mut((address + PAGE_SIZE) as *mut IdtGate, IDT_ENTRIES) };
    let gate = IdtGate::new(fault_handler);

    idt.fill(gate);
    if idt.iter().any(|entry| *entry != gate) {
        return Err(EFI_LOAD_ERROR);
    }
    // Preparer GDTR et IDTR.
    let gdtr = table_pointer(gdt_physical, (size_of::<[u64; 3]>() - 1) as u16);
    let idtr = table_pointer(idt_physical, (PAGE_SIZE - 1) as u16);

    for (offset, expected) in [(GDTR_OFFSET, gdtr), (IDTR_OFFSET, idtr)] {
        let stored =
            unsafe { slice::from_raw_parts_mut((address + offset) as *mut u8, expected.len()) };

        stored.copy_from_slice(&expected);

        if &*stored != expected.as_slice() {
            return Err(EFI_LOAD_ERROR);
        }
    }

    Ok(DescriptorTables {
        gdt_physical,
        idt_physical,
        gdtr_physical,
        idtr_physical,
        fault_handler,
    })
}

/// Installs the Northstar descriptor registers
/// and verifies their values
///
/// # Safety
///
/// Must be called in Ring 0, after ExitBootServices,
/// with interrupts disabled. Firmware identity mappings
/// and the descriptor allocations must remain accessible
pub(crate) unsafe fn install_and_verify(tables: &DescriptorTables) -> Result<(), EfiStatus> {
    let gdtr_address = usize::try_from(tables.gdtr_physical).map_err(|_| EFI_LOAD_ERROR)?;
    let idtr_address = usize::try_from(tables.idtr_physical).map_err(|_| EFI_LOAD_ERROR)?;

    if gdtr_address == 0 || idtr_address == 0 {
        return Err(EFI_LOAD_ERROR);
    }

    let expected_gdtr = table_pointer(tables.gdt_physical, (size_of::<[u64; 3]>() - 1) as u16);
    let expected_idtr = table_pointer(tables.idt_physical, (PAGE_SIZE - 1) as u16);

    let gdtr_source = gdtr_address as *const [u8; 10];
    let idtr_source = idtr_address as *const [u8; 10];
    // Verify the source descriptors before loading them
    let stored_gdtr = unsafe { ptr::read_unaligned(gdtr_source) };
    let stored_idtr = unsafe { ptr::read_unaligned(idtr_source) };

    if stored_gdtr != expected_gdtr || stored_idtr != expected_idtr {
        return Err(EFI_LOAD_ERROR);
    }

    let mut actual_gdtr = [0u8; 10];
    let mut actual_idtr = [0u8; 10];
    // SAFETY :
    // The processor is in Ring 0 with interrupts
    // disabled. Both pseudo-descriptors are valid.
    // CR3 and the current stack remain unchanged.
    unsafe {
        asm!(
            "lgdt [{gdtr}]",
            "lidt [{idtr}]",
            "sgdt [{gdtr_output}]",
            "sidt [{idtr_output}]",

            gdtr = in(reg) gdtr_source,
            idtr = in(reg) idtr_source,

            gdtr_output = in(reg) actual_gdtr.as_mut_ptr(),
            idtr_output = in(reg) actual_idtr.as_mut_ptr(),

            options(nostack, preserves_flags)
        );
    }

    if actual_gdtr != expected_gdtr || actual_idtr != expected_idtr {
        return Err(EFI_LOAD_ERROR);
    }

    Ok(())
}
