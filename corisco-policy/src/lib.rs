//! Decides what the device may sign. The phone is untrusted: it sends whole invoices and
//! transactions, and everything shown or signed is worked out here from those bytes.

mod claim;
mod claimed;
mod invoice;
mod payment;
mod provider;
mod taproot;
mod tx;

pub use claim::{is_sent_by_provider, Consent, UncheckedClaims};
pub use claimed::ClaimedLeaves;
pub use invoice::{Invoice, InvoiceError};
pub use payment::{Approval, PaymentRequest, Refused, Spend, APPROVAL_TTL};
pub use provider::{is_provider_key, Network};
pub use tx::{PrevOut, Transaction};
