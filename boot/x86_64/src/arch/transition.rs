use core::arch::global_asm;

global_asm!(
    ".text",
    ".p2align 12, 0xcc",
    ".global northstar_transition_stub",
    "northstar_transition_stub:",
    "ud2",
    ".global northstar_transition_fault",
    "northstar_transition_fault:",
    "cli",
    // Attendre que COM1 puisse transmettre.
    "mov dx, 0x3FD",
    "1:",
    "in al, dx",
    "test al, 0x20",
    "jz 1b",
    // Envoyer le caractere '!' sur COM1
    "mov dx, 0x3F8",
    "mov al, 0x21",
    "out dx, al",
    // Arret definitif
    "2:",
    "hlt",
    "jmp 2b",
    ".p2align 12, 0xcc",
    ".global northstar_transition_end",
    "northstar_transition_end:"
);

unsafe extern "C" {
    fn northstar_transition_stub();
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
