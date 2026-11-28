//! The visible signature stamp (no I/O): TrueType fonts, logo, layout and placement.

pub mod font;
pub mod layout;
pub mod logo;
pub mod placement;

pub use font::{Font, FontCatalog, FontFamily};
pub use layout::{StampLayout, StampStyle, StampText};
pub use logo::Logo;
