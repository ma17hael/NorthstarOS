use core::slice;

use northstar_boot_protocol::BOOT_INFO_VIRTUAL_BASE;

use super::memory_map::{MEMORY_MAP_VIRTUAL_BASE, ReservedMemoryMap};
use super::{EFI_LOAD_ERROR, read_exact_at, stage::StageReport};

use super::stack::{KernelStack, STACK_GUARD_VIRTUAL, STACK_PAGES, STACK_VIRTUAL_BASE};
use crate::arch::descriptors::{
    self, DESCRIPTOR_PAGES, DescriptorTables, GDT_VIRTUAL_BASE, IDT_VIRTUAL_BASE,
};
use crate::arch::transition;
use crate::arch::x86_64::{self, CpuState};
use crate::elf::header::ElfHeader;
use crate::elf::program::{PROGRAM_HEADER_SIZE, PT_LOAD, ProgramHeader};
use crate::uefi::file::FileProtocol;
use crate::uefi::services::{ALLOCATE_ANY_PAGES, BootServices, EFI_LOADER_DATA};
use crate::uefi::types::{EFI_SUCCESS, EfiStatus};

const PAGE_SIZE: u64 = 4096;
const TABLE_ENTRIES: usize = 512;
const TABLE_PAGES: usize = 4;
const MAX_KERNEL_PAGES: usize = 512;

const KERNEL_VIRTUAL_BASE: u64 = 0xFFFF_8000_0000_0000;

const ADDRESS_MASK: u64 = 0x000F_FFFF_FFFF_F000;

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const NO_EXECUTE: u64 = 1 << 63;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

const PAGE_PRESENT: u8 = 1;
const PAGE_WRITABLE: u8 = 2;
const PAGE_EXECUTABLE: u8 = 4;

const TRANSITION_TABLE_PAGES: usize = 3;
const TRANSITION_STACK_GUARD_PAGES: usize = 1;
const TRANSITION_STACK_PAGES: usize = 1;

const TRANSITION_ALLOCATION_PAGES: usize = TRANSITION_TABLE_PAGES
    + DESCRIPTOR_PAGES
    + TRANSITION_STACK_GUARD_PAGES
    + TRANSITION_STACK_PAGES;

pub(super) struct MappingReport {
    pub pml4_physical: u64,
    pub virtual_base: u64,
    pub entry_virtual: u64,
    pub mapped_pages: usize,
    pub writable_pages: usize,
    pub executable_pages: usize,
    pub stack_mapped_pages: usize,
    pub stack_top_virtual: u64,
    pub transition: Option<TransitionMapping>,
}

pub(super) struct TransitionMapping {
    pub code_address: u64,
    pub tables_physical: u64,
    pub descriptors: DescriptorTables,

    pub stack_guard_physical: u64,
    pub stack_physical: u64,
    pub stack_top: u64,
}

pub(super) fn build_kernel_mapping(
    file: *mut FileProtocol,
    services: &BootServices,
    elf: &ElfHeader,
    kernel: &StageReport,
    stack: &KernelStack,
) -> Result<MappingReport, EfiStatus> {
    // Le prototype accepte une image situee dans
    // une seule region virtuelle de 2 Mio
    if kernel.pages == 0 || kernel.pages > MAX_KERNEL_PAGES {
        return Err(EFI_LOAD_ERROR);
    }

    let image_size = (kernel.pages as u64)
        .checked_mul(PAGE_SIZE)
        .ok_or(EFI_LOAD_ERROR)?;

    let kernel_end = KERNEL_VIRTUAL_BASE
        .checked_add(image_size)
        .ok_or(EFI_LOAD_ERROR)?;

    if kernel_end > STACK_GUARD_VIRTUAL {
        return Err(EFI_LOAD_ERROR);
    }

    let expected_stack_top = STACK_VIRTUAL_BASE
        .checked_add(STACK_PAGES as u64 * PAGE_SIZE)
        .ok_or(EFI_LOAD_ERROR)?;

    if stack.pages != STACK_PAGES
        || stack.virtual_base != STACK_VIRTUAL_BASE
        || stack.top_virtual != expected_stack_top
    {
        return Err(EFI_LOAD_ERROR);
    }
    // La pile doit utiliser les memes PML4, PDPT
    // et PD que le noyau dans ce prototype
    let stack_last_address = stack.top_virtual.checked_sub(1).ok_or(EFI_LOAD_ERROR)?;

    if (stack.virtual_base >> 21) != (KERNEL_VIRTUAL_BASE >> 21)
        || (stack_last_address >> 21) != (KERNEL_VIRTUAL_BASE >> 21)
    {
        return Err(EFI_LOAD_ERROR);
    }

    let virtual_end = KERNEL_VIRTUAL_BASE
        .checked_add(image_size - 1)
        .ok_or(EFI_LOAD_ERROR)?;

    if (KERNEL_VIRTUAL_BASE >> 21) != (virtual_end >> 21) {
        return Err(EFI_LOAD_ERROR);
    }
    // Permissions attendues, une entree par page.
    // Les pages non couvertes par PT_LOAD restent absentes.
    let mut permissions = [0u8; MAX_KERNEL_PAGES];

    for index in 0..usize::from(elf.program_header_count) {
        let relative = (index as u64)
            .checked_mul(PROGRAM_HEADER_SIZE as u64)
            .ok_or(EFI_LOAD_ERROR)?;

        let offset = elf
            .program_header_offset
            .checked_add(relative)
            .ok_or(EFI_LOAD_ERROR)?;

        let mut bytes = [0u8; PROGRAM_HEADER_SIZE];
        read_exact_at(file, offset, &mut bytes)?;

        let segment = ProgramHeader::parse(&bytes).map_err(|_| EFI_LOAD_ERROR)?;

        if segment.segment_type != PT_LOAD || segment.memory_size == 0 {
            continue;
        }
        // p_flags occupe les octets 4..8
        // de l'en-tête de programme ELF64.
        let flags = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);

        if flags & !(PF_R | PF_W | PF_X) != 0 {
            return Err(EFI_LOAD_ERROR);
        }

        let start = segment
            .virtual_address
            .checked_sub(kernel.virtual_start)
            .ok_or(EFI_LOAD_ERROR)?;

        let end = start
            .checked_add(segment.memory_size)
            .ok_or(EFI_LOAD_ERROR)?;

        if end == 0 || end > image_size {
            return Err(EFI_LOAD_ERROR);
        }

        let first_page = (start / PAGE_SIZE) as usize;
        let last_page = ((end - 1) / PAGE_SIZE) as usize;

        for permission in &mut permissions[first_page..=last_page] {
            *permission |= PAGE_PRESENT;

            if flags & PF_W != 0 {
                *permission |= PAGE_WRITABLE;
            }

            if flags & PF_X != 0 {
                *permission |= PAGE_EXECUTABLE;
            }
        }
    }
    // Refuser une page simultanement inscriptible
    // et executable. Deux segments peuvent partager
    // une page sans se chevaucher en octets.
    for permission in &permissions[..kernel.pages] {
        if permission & PAGE_WRITABLE != 0 && permission & PAGE_EXECUTABLE != 0 {
            return Err(EFI_LOAD_ERROR);
        }
    }

    let entry_page = (kernel.entry_offset / PAGE_SIZE) as usize;

    if entry_page >= kernel.pages || permissions[entry_page] & PAGE_EXECUTABLE == 0 {
        return Err(EFI_LOAD_ERROR);
    }

    let entry_virtual = KERNEL_VIRTUAL_BASE
        .checked_add(kernel.entry_offset)
        .ok_or(EFI_LOAD_ERROR)?;
    // Reserver quatre tables :
    // PML4, PDPT, PD et PT.
    let mut tables_physical = 0u64;

    let status = unsafe {
        (services.allocate_pages)(
            ALLOCATE_ANY_PAGES,
            EFI_LOADER_DATA,
            TABLE_PAGES,
            &mut tables_physical,
        )
    };

    if status != EFI_SUCCESS {
        return Err(status);
    }

    let result = (|| -> Result<MappingReport, EfiStatus> {
        if tables_physical == 0 || !tables_physical.is_multiple_of(PAGE_SIZE) {
            return Err(EFI_LOAD_ERROR);
        }

        let pdpt = tables_physical
            .checked_add(PAGE_SIZE)
            .ok_or(EFI_LOAD_ERROR)?;

        let pd = tables_physical
            .checked_add(2 * PAGE_SIZE)
            .ok_or(EFI_LOAD_ERROR)?;

        let pt = tables_physical
            .checked_add(3 * PAGE_SIZE)
            .ok_or(EFI_LOAD_ERROR)?;

        for address in [tables_physical, pdpt, pd, pt] {
            if address & !ADDRESS_MASK != 0 {
                return Err(EFI_LOAD_ERROR);
            }
        }

        let address = usize::try_from(tables_physical).map_err(|_| EFI_LOAD_ERROR)?;
        // SAFETY:
        // Notre prototype sous EDK II/QEMU utilise
        // le mapping physique accessible du firmware.
        // Ces tables ne seront pas actives dans CR3.
        let entries =
            unsafe { slice::from_raw_parts_mut(address as *mut u64, TABLE_PAGES * TABLE_ENTRIES) };

        entries.fill(0);

        let pml4_index = ((KERNEL_VIRTUAL_BASE >> 39) & 0x1FF) as usize;
        let pdpt_index = ((KERNEL_VIRTUAL_BASE >> 30) & 0x1FF) as usize;
        let pd_index = ((KERNEL_VIRTUAL_BASE >> 21) & 0x1FF) as usize;
        let pt_index = ((KERNEL_VIRTUAL_BASE >> 12) & 0x1FF) as usize;

        if pt_index + kernel.pages > TABLE_ENTRIES {
            return Err(EFI_LOAD_ERROR);
        }

        let table_flags = PRESENT | WRITABLE;

        entries[pml4_index] = pdpt | table_flags;
        entries[TABLE_ENTRIES + pdpt_index] = pd | table_flags;
        entries[2 * TABLE_ENTRIES + pd_index] = pt | table_flags;

        let mut mapped_pages = 0usize;
        let mut writable_pages = 0usize;
        let mut executable_pages = 0usize;
        // Mapper les pages du noyau.
        for (index, permission) in permissions[..kernel.pages].iter().enumerate() {
            if permission & PAGE_PRESENT == 0 {
                continue;
            }

            let physical = kernel
                .physical_base
                .checked_add(index as u64 * PAGE_SIZE)
                .ok_or(EFI_LOAD_ERROR)?;

            if physical & !ADDRESS_MASK != 0 {
                return Err(EFI_LOAD_ERROR);
            }

            let mut flags = PRESENT;

            if permission & PAGE_WRITABLE != 0 {
                flags |= WRITABLE;
                writable_pages += 1;
            }

            if permission & PAGE_EXECUTABLE == 0 {
                flags |= NO_EXECUTE;
            } else {
                executable_pages += 1;
            }

            entries[3 * TABLE_ENTRIES + pt_index + index] = physical | flags;

            mapped_pages += 1;
        }
        // Verifier les liens entre les quatres tables
        if entries[pml4_index] != (pdpt | table_flags)
            || entries[TABLE_ENTRIES + pdpt_index] != (pd | table_flags)
            || entries[2 * TABLE_ENTRIES + pd_index] != (pt | table_flags)
        {
            return Err(EFI_LOAD_ERROR);
        }
        //Verifier chaque PTE et les pages absentes.
        for (index, permission) in permissions[..kernel.pages].iter().enumerate() {
            let actual = entries[3 * TABLE_ENTRIES + pt_index + index];

            if permission & PAGE_PRESENT == 0 {
                if actual != 0 {
                    return Err(EFI_LOAD_ERROR);
                }
                continue;
            }

            let physical = kernel
                .physical_base
                .checked_add(index as u64 * PAGE_SIZE)
                .ok_or(EFI_LOAD_ERROR)?;

            let mut expected = physical | PRESENT;

            if permission & PAGE_WRITABLE != 0 {
                expected |= WRITABLE;
            }

            if permission & PAGE_EXECUTABLE == 0 {
                expected |= NO_EXECUTE;
            }

            if actual != expected {
                return Err(EFI_LOAD_ERROR);
            }
        }
        // Mapper les huit pages de la pile
        let stack_first_index = ((stack.virtual_base >> 12) & 0x1FF) as usize;

        let guard_index = ((STACK_GUARD_VIRTUAL >> 12) & 0x1FF) as usize;

        let stack_end_index = stack_first_index
            .checked_add(stack.pages)
            .ok_or(EFI_LOAD_ERROR)?;

        if guard_index + 1 != stack_first_index || stack_end_index > TABLE_ENTRIES {
            return Err(EFI_LOAD_ERROR);
        }
        // La page de garde ne doit posseder aucune PTE.
        let guard_entry = 3 * TABLE_ENTRIES + guard_index;

        if entries[guard_entry] != 0 {
            return Err(EFI_LOAD_ERROR);
        }

        for index in 0..stack.pages {
            let offset = (index as u64)
                .checked_mul(PAGE_SIZE)
                .ok_or(EFI_LOAD_ERROR)?;

            let physical = stack
                .physical_base
                .checked_add(offset)
                .ok_or(EFI_LOAD_ERROR)?;

            if physical == 0 || physical & !ADDRESS_MASK != 0 {
                return Err(EFI_LOAD_ERROR);
            }

            let entry_index = 3 * TABLE_ENTRIES + stack_first_index + index;

            if entries[entry_index] != 0 {
                return Err(EFI_LOAD_ERROR);
            }

            entries[entry_index] = physical | PRESENT | WRITABLE | NO_EXECUTE;
        }
        // Verifier que la page de garde est absente.
        if entries[guard_entry] != 0 {
            return Err(EFI_LOAD_ERROR);
        }
        // Verifier chaque entree de la pile.
        for index in 0..stack.pages {
            let physical = stack
                .physical_base
                .checked_add(index as u64 * PAGE_SIZE)
                .ok_or(EFI_LOAD_ERROR)?;

            let expected = physical | PRESENT | WRITABLE | NO_EXECUTE;

            let entry_index = 3 * TABLE_ENTRIES + stack_first_index + index;

            if entries[entry_index] != expected {
                return Err(EFI_LOAD_ERROR);
            }
        }

        Ok(MappingReport {
            pml4_physical: tables_physical,
            virtual_base: KERNEL_VIRTUAL_BASE,
            entry_virtual,
            mapped_pages,
            writable_pages,
            executable_pages,
            stack_mapped_pages: stack.pages,
            stack_top_virtual: stack.top_virtual,
            transition: None,
        })
    })();
    // En cas de succes, conserver les tables.
    // En cas d'echec, liberer leur allocation.
    match result {
        Ok(report) => Ok(report),
        Err(error) => {
            let free_status = unsafe { (services.free_pages)(tables_physical, TABLE_PAGES) };

            if free_status != EFI_SUCCESS {
                return Err(free_status);
            }

            Err(error)
        }
    }
}

pub(super) fn release_kernel_mapping(
    mapping: MappingReport,
    services: &BootServices,
) -> Result<(), EfiStatus> {
    let transition_status = match mapping.transition {
        Some(transition) => unsafe {
            (services.free_pages)(transition.tables_physical, TRANSITION_ALLOCATION_PAGES)
        },
        None => EFI_SUCCESS,
    };
    let kernel_status = unsafe { (services.free_pages)(mapping.pml4_physical, TABLE_PAGES) };

    if transition_status != EFI_SUCCESS {
        return Err(transition_status);
    }
    if kernel_status != EFI_SUCCESS {
        return Err(kernel_status);
    }

    Ok(())
}

pub(super) fn map_boot_info(
    mapping: &MappingReport,
    boot_info_physical: u64,
) -> Result<u64, EfiStatus> {
    // Verifier l'address physique de BootInfo.
    if boot_info_physical == 0
        || !boot_info_physical.is_multiple_of(PAGE_SIZE)
        || boot_info_physical & !ADDRESS_MASK != 0
    {
        return Err(EFI_LOAD_ERROR);
    }
    // BootInfo doit rester dans la meme region
    // virtuelle de 2 Mio que le noyau.
    if (BOOT_INFO_VIRTUAL_BASE >> 21) != (mapping.virtual_base >> 21) {
        return Err(EFI_LOAD_ERROR);
    }
    // Ne pas chevaucher la pile.
    if BOOT_INFO_VIRTUAL_BASE < mapping.stack_top_virtual {
        return Err(EFI_LOAD_ERROR);
    }
    // Nos quatre tables sont contigues :
    // PML4, PDPT, PD puis PT.
    let pt_physical = mapping
        .pml4_physical
        .checked_add(3 * PAGE_SIZE)
        .ok_or(EFI_LOAD_ERROR)?;

    let pt_address = usize::try_from(pt_physical).map_err(|_| EFI_LOAD_ERROR)?;
    // SAFETY:
    // Prototype EDK II/QEMU x86-64.
    // Les pages des tables sont encore reservees
    // et accessibles par le mapping du firmware
    // Elles ne sont pas actives dans CR3.
    let table = unsafe { slice::from_raw_parts_mut(pt_address as *mut u64, TABLE_ENTRIES) };

    let index = ((BOOT_INFO_VIRTUAL_BASE >> 12) & 0x1FF) as usize;
    // Refuser d'ecraser une entree existante.
    if table[index] != 0 {
        return Err(EFI_LOAD_ERROR);
    }
    // Present, lecture seule, non executable.
    let entry = boot_info_physical | PRESENT | NO_EXECUTE;

    table[index] = entry;
    // Verification du mapping construit.
    if table[index] != entry {
        return Err(EFI_LOAD_ERROR);
    }
    // La page de garde doit rester inaccessible
    let guard_index = ((STACK_GUARD_VIRTUAL >> 12) & 0x1FF) as usize;

    if table[guard_index] != 0 {
        return Err(EFI_LOAD_ERROR);
    }

    Ok(BOOT_INFO_VIRTUAL_BASE)
}

pub(super) fn map_memory_map(
    mapping: &MappingReport,
    reserved: &ReservedMemoryMap,
) -> Result<u64, EfiStatus> {
    if reserved.pages == 0
        || reserved.pages > 64
        || reserved.physical_base == 0
        || !reserved.physical_base.is_multiple_of(PAGE_SIZE)
    {
        return Err(EFI_LOAD_ERROR);
    }

    let length = (reserved.pages as u64)
        .checked_mul(PAGE_SIZE)
        .ok_or(EFI_LOAD_ERROR)?;

    let virtual_end = MEMORY_MAP_VIRTUAL_BASE
        .checked_add(length - 1)
        .ok_or(EFI_LOAD_ERROR)?;
    // Toute la carte doit rester dans la meme
    // region de 2 Mio que le noyau.
    if (MEMORY_MAP_VIRTUAL_BASE >> 21) != (mapping.virtual_base >> 21)
        || (virtual_end >> 21) != (mapping.virtual_base >> 21)
        || MEMORY_MAP_VIRTUAL_BASE < BOOT_INFO_VIRTUAL_BASE + PAGE_SIZE
    {
        return Err(EFI_LOAD_ERROR);
    }

    let pt_physical = mapping
        .pml4_physical
        .checked_add(3 * PAGE_SIZE)
        .ok_or(EFI_LOAD_ERROR)?;

    let pt_address = usize::try_from(pt_physical).map_err(|_| EFI_LOAD_ERROR)?;
    // SAFETY: les tables existent et sont encore
    // accessible dans le mapping UEFI courant
    let table = unsafe { slice::from_raw_parts_mut(pt_address as *mut u64, TABLE_ENTRIES) };

    let first_index = ((MEMORY_MAP_VIRTUAL_BASE >> 12) & 0x1FF) as usize;

    let end_index = first_index
        .checked_add(reserved.pages)
        .ok_or(EFI_LOAD_ERROR)?;

    if end_index > TABLE_ENTRIES {
        return Err(EFI_LOAD_ERROR);
    }
    // Verification avant toute modification
    for index in 0..reserved.pages {
        let offset = (index as u64)
            .checked_mul(PAGE_SIZE)
            .ok_or(EFI_LOAD_ERROR)?;

        let physical = reserved
            .physical_base
            .checked_add(offset)
            .ok_or(EFI_LOAD_ERROR)?;

        if physical & !ADDRESS_MASK != 0 || table[first_index + index] != 0 {
            return Err(EFI_LOAD_ERROR);
        }
    }
    // Installer les PTE lecture seule et NX
    for index in 0..reserved.pages {
        let physical = reserved.physical_base + index as u64 * PAGE_SIZE;

        table[first_index + index] = physical | PRESENT | NO_EXECUTE;
    }
    // Verifier les entrees installees.
    for index in 0..reserved.pages {
        let physical = reserved.physical_base + index as u64 * PAGE_SIZE;

        let expected = physical | PRESENT | NO_EXECUTE;

        if table[first_index + index] != expected {
            return Err(EFI_LOAD_ERROR);
        }
    }
    // La page de garde doit rester absente.
    let guard_index = ((STACK_GUARD_VIRTUAL >> 12) & 0x1FF) as usize;

    if table[guard_index] != 0 {
        return Err(EFI_LOAD_ERROR);
    }

    Ok(MEMORY_MAP_VIRTUAL_BASE)
}

pub(super) fn map_transition(
    mapping: &mut MappingReport,
    services: &BootServices,
    cpu: &CpuState,
) -> Result<(), EfiStatus> {
    if !cpu.validate() || mapping.transition.is_some() {
        return Err(EFI_LOAD_ERROR);
    }

    let (code_address, code_end) = transition::code_range();

    let physical_mask = cpu.physical_address_mask();
    // Le trampoline doit occuper exactement
    // une page alignee dans la moitie basse.
    if code_address == 0
        || code_address >= (1u64 << 47)
        || code_address & !physical_mask != 0
        || code_end.checked_sub(code_address) != Some(PAGE_SIZE)
    {
        return Err(EFI_LOAD_ERROR);
    }
    // SAFETY:
    // Nous sommes toujours sous UEFI dans QEMU.
    let identity_verified = unsafe { x86_64::verify_identity_executable(cpu, code_address) };

    if !identity_verified {
        return Err(EFI_LOAD_ERROR);
    }
    // Verifier que les quatres tables existantes
    // repectent la longueur physique du CPU.
    let last_table = mapping
        .pml4_physical
        .checked_add(3 * PAGE_SIZE)
        .ok_or(EFI_LOAD_ERROR)?;

    if mapping.pml4_physical == 0
        || mapping.pml4_physical & !physical_mask != 0
        || last_table & !physical_mask != 0
    {
        return Err(EFI_LOAD_ERROR);
    }

    let root_address = usize::try_from(mapping.pml4_physical).map_err(|_| EFI_LOAD_ERROR)?;

    let pml4_index = ((code_address >> 39) & 0x1FF) as usize;
    let pdpt_index = ((code_address >> 30) & 0x1FF) as usize;
    let pd_index = ((code_address >> 21) & 0x1FF) as usize;
    let pt_index = ((code_address >> 12) & 0x1FF) as usize;
    // Verifier les adresses physiques utilisees
    // par les quatres tables deja construites.
    {
        let existing = unsafe {
            slice::from_raw_parts(root_address as *const u64, TABLE_PAGES * TABLE_ENTRIES)
        };

        for entry in existing {
            if entry & PRESENT != 0 && entry & ADDRESS_MASK & !physical_mask != 0 {
                return Err(EFI_LOAD_ERROR);
            }
        }
        // Ne pas ecraser une branche existante.
        if existing[pml4_index] != 0 {
            return Err(EFI_LOAD_ERROR);
        }
    }
    // Reserver PDPT, PD, PT de transition
    let mut tables_physical = 0u64;

    let status = unsafe {
        (services.allocate_pages)(
            ALLOCATE_ANY_PAGES,
            EFI_LOADER_DATA,
            TRANSITION_ALLOCATION_PAGES,
            &mut tables_physical,
        )
    };

    if status != EFI_SUCCESS {
        return Err(status);
    }

    let result = (|| -> Result<TransitionMapping, EfiStatus> {
        let pdpt = tables_physical;
        let pd = pdpt.checked_add(PAGE_SIZE).ok_or(EFI_LOAD_ERROR)?;
        let pt = pdpt.checked_add(2 * PAGE_SIZE).ok_or(EFI_LOAD_ERROR)?;

        for address in [pdpt, pd, pt] {
            if address == 0 || address & !physical_mask != 0 {
                return Err(EFI_LOAD_ERROR);
            }
        }

        let address = usize::try_from(tables_physical).map_err(|_| EFI_LOAD_ERROR)?;
        // SAFETY:
        // Trois pages contigues viennent d'etre
        // allouees et les tables sont incactives.
        let entries = unsafe {
            slice::from_raw_parts_mut(address as *mut u64, TRANSITION_TABLE_PAGES * TABLE_ENTRIES)
        };

        entries.fill(0);

        let table_flags = PRESENT | WRITABLE;

        entries[pdpt_index] = pd | table_flags;

        entries[TABLE_ENTRIES + pd_index] = pt | table_flags;
        // Mapping d'idetité du trampoline.
        // Lecture seule et exectable.
        entries[2 * TABLE_ENTRIES + pt_index] = code_address | PRESENT;
        // Verifier les trois entrees.
        if entries[pdpt_index] != (pd | table_flags)
            || entries[TABLE_ENTRIES + pd_index] != (pt | table_flags)
            || entries[2 * TABLE_ENTRIES + pt_index] != (code_address | PRESENT)
        {
            return Err(EFI_LOAD_ERROR);
        }
        // Les deux pages de descripteurs se trouvent
        // immediatement apres PDPT, PD et PT.
        let descriptors_physical = tables_physical
            .checked_add(TRANSITION_TABLE_PAGES as u64 * PAGE_SIZE)
            .ok_or(EFI_LOAD_ERROR)?;

        let last_descriptor_page = descriptors_physical
            .checked_add(PAGE_SIZE)
            .ok_or(EFI_LOAD_ERROR)?;

        if descriptors_physical & !physical_mask != 0 || last_descriptor_page & !physical_mask != 0
        {
            return Err(EFI_LOAD_ERROR);
        }

        let fault_handler = transition::fault_address();
        // Le gestionnaire doit se trouver dans
        // la page executable deja mappee
        if fault_handler < code_address || fault_handler >= code_end {
            return Err(EFI_LOAD_ERROR);
        }
        // SAFETY:
        // les deux pages appartiennent a notre
        // allocation et sont encore accessible sous UEFI
        let descriptors = unsafe { descriptors::prepare(descriptors_physical, fault_handler) }?;
        // The transition stack follows descriptors pages
        let stack_guard_physical = tables_physical
            .checked_add((TRANSITION_ALLOCATION_PAGES + DESCRIPTOR_PAGES) as u64 * PAGE_SIZE)
            .ok_or(EFI_LOAD_ERROR)?;
        let stack_physical = stack_guard_physical
            .checked_add(PAGE_SIZE)
            .ok_or(EFI_LOAD_ERROR)?;
        let stack_top = stack_physical
            .checked_add(PAGE_SIZE)
            .ok_or(EFI_LOAD_ERROR)?;
        // The existing identity PT only covers one 2MiB region.
        for physical in [stack_guard_physical, stack_physical] {
            if !physical.is_multiple_of(PAGE_SIZE)
                || physical & !physical_mask != 0
                || physical >> 21 != code_address >> 21
                || physical == code_address
            {
                return Err(EFI_LOAD_ERROR);
            }
        }
        // Initialize the future transition stack
        let stack_address = usize::try_from(stack_physical).map_err(|_| EFI_LOAD_ERROR)?;
        // SAFETY :
        // The page belongs to the allocation and is writable
        // through the current firmware mapping
        unsafe {
            core::ptr::write_bytes(stack_address as *mut u8, 0, PAGE_SIZE as usize);
        }

        // Relier la branche à la PML4 existante.
        // Cette operation est effectuee en dernier.
        let root = unsafe { slice::from_raw_parts_mut(root_address as *mut u64, TABLE_ENTRIES) };

        if root[pml4_index] != 0 {
            return Err(EFI_LOAD_ERROR);
        }

        root[pml4_index] = pdpt | table_flags;

        Ok(TransitionMapping {
            code_address,
            tables_physical,
            descriptors,
            stack_guard_physical,
            stack_physical,
            stack_top,
        })
    })();

    match result {
        Ok(report) => {
            mapping.transition = Some(report);
            Ok(())
        }
        Err(status) => {
            let free_status =
                unsafe { (services.free_pages)(tables_physical, TRANSITION_ALLOCATION_PAGES) };

            if free_status != EFI_SUCCESS {
                return Err(free_status);
            }

            Err(status)
        }
    }
}

pub(super) fn map_descriptor_tables(
    mapping: &MappingReport,
    cpu: &CpuState,
) -> Result<(), EfiStatus> {
    let transition = mapping.transition.as_ref().ok_or(EFI_LOAD_ERROR)?;

    if !cpu.validate() || !cpu.nx_enabled() || !cpu.write_protect_enabled() {
        return Err(EFI_LOAD_ERROR);
    }

    let physical_mask = cpu.physical_address_mask();
    let code_address = transition.code_address;

    let gdt_physical = transition.descriptors.gdt_physical;
    let idt_physical = transition.descriptors.idt_physical;

    let physical_pages = [gdt_physical, idt_physical];
    let virtual_pages = [GDT_VIRTUAL_BASE, IDT_VIRTUAL_BASE];
    // Notre prototype utilise une seule table PT
    // pour les mappings d'identite de transition.
    // Les trois pages doivent donc appartenir
    // a la meme region physique de 2 Mio.
    for physical in physical_pages {
        if physical == 0
            || !physical.is_multiple_of(PAGE_SIZE)
            || physical & !physical_mask != 0
            || physical >> 21 != code_address >> 21
            || physical == code_address
        {
            return Err(EFI_LOAD_ERROR);
        }
    }
    // Table PT de la branche Lower Half :
    // PDPT, PD, PT de transition
    let identity_pt_physical = transition
        .tables_physical
        .checked_add(2 * PAGE_SIZE)
        .ok_or(EFI_LOAD_ERROR)?;
    // Table PT de la branche Higher Half :
    // PML4, PDPT, PD, PT du noyau.
    let kernel_pt_physical = mapping
        .pml4_physical
        .checked_add(3 * PAGE_SIZE)
        .ok_or(EFI_LOAD_ERROR)?;

    for physical in [identity_pt_physical, kernel_pt_physical] {
        if physical == 0 || physical & !physical_mask != 0 {
            return Err(EFI_LOAD_ERROR);
        }
    }

    let identity_address = usize::try_from(identity_pt_physical).map_err(|_| EFI_LOAD_ERROR)?;
    let kernel_address = usize::try_from(kernel_pt_physical).map_err(|_| EFI_LOAD_ERROR)?;
    // SAFETY:
    // Les deux tables PT sont reservees,
    // physiquement accessible sous UEFI
    // et pas encore activés dans CR3.
    let identity_pt =
        unsafe { slice::from_raw_parts_mut(identity_address as *mut u64, TABLE_ENTRIES) };
    let kernel_pt = unsafe { slice::from_raw_parts_mut(kernel_address as *mut u64, TABLE_ENTRIES) };
    // Verifier le mapping du trampoline existant.
    let code_index = ((code_address >> 12) & 0x1FF) as usize;

    if identity_pt[code_index] != code_address | PRESENT {
        return Err(EFI_LOAD_ERROR);
    }
    // Verification de toutes les entrees
    // avant modification
    for index in 0..physical_pages.len() {
        let physical = physical_pages[index];
        let virtual_address = virtual_pages[index];

        let identity_index = ((physical >> 12) & 0x1FF) as usize;
        let virtual_index = ((virtual_address >> 12) & 0x1FF) as usize;

        if identity_pt[identity_index] != 0 || kernel_pt[virtual_index] != 0 {
            return Err(EFI_LOAD_ERROR);
        }
    }
    // GDT et IDT : presente
    // en lecture seule et non executables.
    let flags = PRESENT | NO_EXECUTE;

    for index in 0..physical_pages.len() {
        let physical = physical_pages[index];
        let virtual_address = virtual_pages[index];

        let identity_index = ((physical >> 12) & 0x1FF) as usize;
        let virtual_index = ((virtual_address >> 12) & 0x1FF) as usize;

        let entry = physical | flags;

        identity_pt[identity_index] = entry;
        kernel_pt[virtual_index] = entry;
    }
    // Verifier les quatres PTE installees
    for index in 0..physical_pages.len() {
        let physical = physical_pages[index];
        let virtual_address = virtual_pages[index];

        let identity_index = ((physical >> 12) & 0x1FF) as usize;
        let virtual_index = ((virtual_address >> 12) & 0x1FF) as usize;

        let expected = physical | flags;

        if identity_pt[identity_index] != expected || kernel_pt[virtual_index] != expected {
            return Err(EFI_LOAD_ERROR);
        }
    }

    Ok(())
}

pub(super) fn map_transition_stack(
    mapping: &MappingReport,
    cpu: &CpuState,
) -> Result<(), EfiStatus> {
    let transition = mapping.transition.as_ref().ok_or(EFI_LOAD_ERROR)?;

    if !cpu.validate() || !cpu.nx_enabled() || !cpu.write_protect_enabled() {
        return Err(EFI_LOAD_ERROR);
    }

    let physical_mask = cpu.physical_address_mask();

    let guard = transition.stack_guard_physical;
    let stack = transition.stack_physical;

    if stack == 0
        || !stack.is_multiple_of(PAGE_SIZE)
        || guard.checked_add(PAGE_SIZE) != Some(stack)
        || stack.checked_add(PAGE_SIZE) != Some(transition.stack_top)
        || stack & !physical_mask != 0
        || guard & !physical_mask != 0
        || stack >> 21 != transition.code_address >> 21
        || guard >> 21 != transition.code_address >> 21
    {
        return Err(EFI_LOAD_ERROR);
    }

    let pt_physical = transition
        .tables_physical
        .checked_add(2 * PAGE_SIZE)
        .ok_or(EFI_LOAD_ERROR)?;
    let pt_address = usize::try_from(pt_physical).map_err(|_| EFI_LOAD_ERROR)?;
    // SAFETY:
    // The table is allocated, writable and still
    // accessible under the current firmware mapping.
    let pt = unsafe { slice::from_raw_parts_mut(pt_address as *mut u64, TABLE_ENTRIES) };

    let code_index = ((transition.code_address >> 12) & 0x1FF) as usize;
    let guard_index = ((guard >> 12) & 0x1FF) as usize;
    let stack_index = ((stack >> 12) & 0x1FF) as usize;

    if stack_index != guard_index + 1
        || stack_index == code_index
        || pt[code_index] != (transition.code_address | PRESENT)
        || pt[guard_index] != 0
        || pt[stack_index] != 0
    {
        return Err(EFI_LOAD_ERROR);
    }
    // One writable, non-executable identity-mapped page.
    let expected = stack | PRESENT | WRITABLE | NO_EXECUTE;

    pt[stack_index] = expected;

    if pt[stack_index] != expected || pt[guard_index] != 0 {
        return Err(EFI_LOAD_ERROR);
    }

    Ok(())
}
