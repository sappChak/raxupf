use core::mem;

pub fn bytes_of<T: Sized>(val: &T) -> &[u8] {
    let size = mem::size_of::<T>();
    unsafe { core::slice::from_raw_parts(core::ptr::from_ref::<T>(val).cast::<u8>(), size) }
}
