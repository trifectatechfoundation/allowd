//! The callers of the authority.

use super::{Process, Resolved};
use zbus::{Connection, message::Header, names::UniqueName};
use zbus_polkit::policykit1::Error;

/// The sender of a method call.
pub struct Caller {
    uid: u32,
    process: Option<Process>,
    name: UniqueName<'static>,
}

impl Caller {
    /// The sender of the call with the given header, resolved as a `system-bus-name` subject is.
    pub async fn of(connection: &Connection, header: &Header<'_>) -> Result<Self, Error> {
        let name = Self::name_of(header)?;
        let resolved = Resolved::system_bus_name(connection, name).await?;

        Ok(Self {
            uid: resolved.uid(),
            process: resolved.process(),
            name: name.to_owned(),
        })
    }

    /// The unique name of the sender of the call with the given header, unresolved.
    pub fn name_of<'h>(header: &'h Header<'_>) -> Result<&'h UniqueName<'h>, Error> {
        // The bus sets the sender of every call that it passes on.
        header
            .sender()
            .ok_or_else(|| Error::Failed("The call has no sender".into()))
    }

    /// The uid of the caller's user.
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// The caller's process, where the bus tells it, and it hasn't gone.
    pub fn process(&self) -> Option<Process> {
        self.process
    }

    /// The caller's unique name.
    pub fn name(&self) -> &UniqueName<'static> {
        &self.name
    }

    /// The caller with the given uid, process and unique name.
    #[cfg(test)]
    pub fn new(uid: u32, process: Option<Process>, name: UniqueName<'static>) -> Self {
        Self { uid, process, name }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        subject::tests::{failed, process_with},
        tests::{Root, Setup, own_uid},
    };
    use std::process;
    use zbus::Message;

    #[tokio::test]
    async fn the_caller_is_the_sender() {
        let setup = Setup::new(Root::Me).await;
        let name = setup.client.unique_name().unwrap();
        let call = Message::method_call("/", "CheckAuthorization")
            .sender(name)
            .build(&())
            .unwrap();

        let caller = Caller::of(&setup.client, &call.header()).await.unwrap();

        assert_eq!(caller.uid, own_uid());
        assert_eq!(caller.process, Some(process_with(process::id())));
        assert_eq!(caller.name, *name);
    }

    #[tokio::test]
    async fn a_call_without_a_sender_fails() {
        let setup = Setup::new(Root::Me).await;
        let call = Message::method_call("/", "CheckAuthorization")
            .build(&())
            .unwrap();

        let error = Caller::of(&setup.client, &call.header()).await.err();

        assert_eq!(error, Some(failed("The call has no sender")));
    }

    #[tokio::test]
    async fn a_caller_must_be_a_connection() {
        let setup = Setup::new(Root::Me).await;
        // The name that the bus sends its own messages as, which zbus takes for a unique one.
        let call = Message::method_call("/", "CheckAuthorization")
            .sender("org.freedesktop.DBus")
            .build(&())
            .unwrap();

        let error = Caller::of(&setup.client, &call.header()).await.err();

        assert_eq!(
            error,
            Some(failed(
                "Error parsing system-bus-name subject: `org.freedesktop.DBus' is not a valid \
                 unique name"
            ))
        );
    }
}
