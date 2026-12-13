use core::arch::global_asm;

global_asm!(
    ".text",
    ".p2align 12, 0xcc",
    ".global northstar_transition_stub",
    "northstar_transition_stub:",
    // System V AMD64 arguments:
    // RDI = new PML4 physical address
    // RSI = transition stack top
    "cli",
    // Switch to the identity-mapped transition stack
    // before replacing the active page tables.
    "mov rsp, rsi",
    // The next instruction remains in this same
    // identity-mapped executable code page.
    "mov cr3, rdi",
    // Verify that CR3 contains the requested PML4
    "mov rax, cr3",
    "cmp rax, rdi",
    "jne northstar_transition_error",
    // Reload CS using the Northstar GDT selector 0x08.
    // The target stays inside the identity-mapped page.
    "push 0x08",
    "lea rax, [rip + northstar_far_target]",
    "push rax",
    "retfq",
    "northstar_far_target:",
    "mov ax, cs",
    "cmp ax, 0x08",
    "jne northstar_transition_error",
    // Reload the remaining standard data selectors
    "mov ax, 0x10",
    "mov ds, ax",
    "mov es, ax",
    "mov ss, ax",
    // COM1 : wait until transmitter is ready
    "mov dx, 0x3FD",
    "3:",
    "in al, dx",
    "test al, 0x20",
    "jz 3b",
    // 'P' means paging and CS checks passed
    "mov dx, 0x3F8",
    "mov al, 0x50",
    "out dx, al",
    // Successful test: stop permanently
    "4:",
    "hlt",
    "jmp 4b",
    // A verification failed.
    "northstar_transition_error:",
    "mov dx, 0x3FD",
    "5:",
    "in al, dx",
    "test al, 0x20",
    "jz 5b",
    "mov dx, 0x3FD",
    "mov al, 0x45",
    "out dx, al",
    "8:",
    "hlt",
    "jmp 8b",
    // Minimal CPU exception handler.
    ".global northstar_transition_fault",
    "northstar_transition_fault:",
    "cli",
    "mov dx, 0x3FD",
    "6:",
    "in al, dx",
    "test al, 0x20",
    "jz 6b",
    "mov dx, 0x3FD",
    "mov al, 0x21",
    "out dx, al",
    "7:",
    "hlt",
    "jmp 7b",
    // The reserved trampoline occupies one 4 KiB page.
    ".p2align 12, 0xcc",
    ".global northstar_transition_end",
    "northstar_transition_end:"
);

unsafe extern "sysv64" {
    fn northstar_transition_stub(pml4_physical: u64, transition_stack_top: u64) -> !;
}

unsafe extern "C" {
    static northstar_transition_end: u8;
    fn northstar_transition_fault();
}

pub(crate) fn code_range() -> (u64, u64) {
    let start = northstar_transition_stub as *const () as u64;

    let end = &raw const northstar_transition_end as u64;

    (start, end)
}

pub(crate) fn fault_address() -> u64 {
    northstar_transition_fault as *const () as u64
}

/// Switches to Northstar paging and halts after a test
///
/// # Safety
///
/// The supplied CR3 must reference a valid page tables.
/// The trampoline, descriptor tables and transition stack
/// must be identity-mapped with the correct permissions.
/// GDTR and IDTR must already reference Northstar tables.
/// This function never returns.
pub(crate) unsafe fn switch_cr3_for_test(pml4_physical: u64, transition_stack_top: u64) -> ! {
    // SAFETY:
    // All transition invariants must be established
    // by the caller before entering the assembly stub.
    unsafe { northstar_transition_stub(pml4_physical, transition_stack_top) }
}
