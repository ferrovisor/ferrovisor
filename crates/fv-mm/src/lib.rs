//! fv-mm — frame allocator and a generic 4-level page-table builder (host PTEs now;
//! EPT / VT-d formats plug in via `PteFormat`). Pure logic: physical memory is accessed
//! through the `PhysMem` trait so everything is host-testable.
#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod account;
pub mod cow;
pub mod frame;
pub mod paging;
pub mod pool;
pub mod ramlayout;
pub mod table;

pub use frame::{FrameAllocator, FrameError};
pub use paging::{Attrs, HostFormat, MemType, PageSize, PageTable, PhysMem, PteFormat, VtdFormat};

pub const PAGE_SIZE: u64 = 4096;

pub mod guest;
pub use guest::{GuestMemError, GuestMemory, VecGuestMemory};
