// SPDX-License-Identifier: Apache-2.0
//! The contact, in-person, epic1, epictx and profile domain commands serve can run (ADR 0053).
//!
//! serve runs these online, so a command given `--offline` runs here. serve spends with the
//! smallest-first selection and writes no `--out` file, so a command that asks for another
//! selection or a file runs here too. A command that reads a file or standard input is
//! sent with the content in its inline form.

use crate::cli::{
    Command, ContactArgs, ContactCommand, ContactExportArgs, ContactImportArgs, ContactInviteArgs,
    ContactPayloadAckArgs, ContactPayloadArgs, ContactPayloadCommand, ContactPayloadPostArgs,
    DomainCommand, DomainFileArgs, Epic1Args, Epic1Command, Epic1PayArgs, EpictxCommand,
    EpictxOpenArgs, InPersonAnswerArgs, InPersonArgs, InPersonCodeArg, InPersonCommand,
    InPersonInvoiceArgs, InPersonPayArgs, InPersonReadArgs, InPersonReceiveArgs, InPersonScanArg,
    InPersonSendArgs, InPersonTakeArgs, OutFileArg, SelectionArg, SpendArgs,
};
use crate::commands::files;

use super::{Call, CliCall, Finish};

/// Whether the spending options are the ones serve takes: the default selection. A cutoff
/// (`--ttl-blocks`) travels in the command and serve applies it.
const fn plain_spend(spend: &SpendArgs) -> bool {
    matches!(spend.selection, SelectionArg::Smallest)
}

pub(super) fn contact(command: &Command, args: &ContactArgs) -> Option<Call> {
    let ContactArgs {
        command: contact,
        offline,
    } = args;
    if *offline {
        return None;
    }
    match contact {
        ContactCommand::Invite(ContactInviteArgs { kind: None, .. })
        | ContactCommand::Open(_)
        | ContactCommand::Accept(_)
        | ContactCommand::Enter(_)
        | ContactCommand::Collect
        | ContactCommand::Sas(_)
        | ContactCommand::List
        | ContactCommand::Remove(_)
        | ContactCommand::Label(_)
        | ContactCommand::AllowInvoices(_)
        | ContactCommand::Move(_)
        | ContactCommand::MoveHome(_)
        | ContactCommand::Check(_)
        | ContactCommand::KeyCheck(_)
        | ContactCommand::Keys(_)
        | ContactCommand::Invoices
        | ContactCommand::Quarantine => Call::command(command),
        ContactCommand::Export(ContactExportArgs { file }) => {
            Some(Call::ready(CliCall::ContactExport).finish(Finish::ContactBackup(file.clone())))
        }
        ContactCommand::Import(ContactImportArgs { file }) => {
            let file = file.clone();
            Some(Call::read(move || {
                Ok(CliCall::ContactImport {
                    document: files::backup_text(&file)?,
                })
            }))
        }
        ContactCommand::Payload(ContactPayloadArgs { command: payload }) => {
            self::payload(command, payload)
        }
        ContactCommand::Invite(_)
        | ContactCommand::Invoice(_)
        | ContactCommand::PayInvoice(_)
        | ContactCommand::Decline(_)
        | ContactCommand::Seal(_)
        | ContactCommand::OpenSealed(_)
        | ContactCommand::SendSlate(_) => None,
    }
}

fn payload(command: &Command, payload: &ContactPayloadCommand) -> Option<Call> {
    match payload {
        ContactPayloadCommand::Post(ContactPayloadPostArgs { file: None, .. }) => {
            Call::command(command)
        }
        ContactPayloadCommand::Post(given) => {
            let given = given.clone();
            Some(Call::read(move || {
                let hex = files::payload_hex(&given)?;
                Ok(CliCall::of(Command::Contact(ContactArgs {
                    command: ContactCommand::Payload(ContactPayloadArgs {
                        command: ContactPayloadCommand::Post(ContactPayloadPostArgs {
                            hex: Some(hex),
                            file: None,
                            ..given
                        }),
                    }),
                    offline: false,
                })))
            }))
        }
        ContactPayloadCommand::List => Call::command(command),
        ContactPayloadCommand::Ack(ContactPayloadAckArgs { ids }) => match ids.as_slice() {
            [_] => Call::command(command),
            _ => None,
        },
    }
}

/// `command` with the scanned code `code` read here, when it names a file; as it is otherwise.
fn coded(
    command: &Command,
    code: &InPersonCodeArg,
    rebuilt: impl FnOnce(InPersonCodeArg) -> InPersonCommand + Send + 'static,
) -> Option<Call> {
    if code.file.is_none() {
        return Call::command(command);
    }
    let code = code.clone();
    Some(Call::read(move || {
        let hex = files::code_hex(&code)?;
        Ok(CliCall::of(Command::InPerson(InPersonArgs {
            command: rebuilt(InPersonCodeArg {
                hex: Some(hex),
                file: None,
            }),
            offline: false,
        })))
    }))
}

/// As [`coded`], for a code or invoice link scanned to read or pay. A command given a domain's
/// file checks the domain here, so it runs here; a link travels as it is.
fn scanned(
    command: &Command,
    code: &InPersonScanArg,
    rebuilt: impl FnOnce(InPersonScanArg) -> InPersonCommand + Send + 'static,
) -> Option<Call> {
    if code.domain_file.is_some() {
        return None;
    }
    if code.file.is_none() {
        return Call::command(command);
    }
    let code = code.clone();
    Some(Call::read(move || {
        let hex = files::scan_hex(&code)?;
        Ok(CliCall::of(Command::InPerson(InPersonArgs {
            command: rebuilt(InPersonScanArg {
                hex: Some(hex),
                file: None,
                link: None,
                domain_file: None,
            }),
            offline: false,
        })))
    }))
}

/// `in-person pay`: the scanned code is read here when it names a file.
fn in_person_pay(command: &Command, pay: &InPersonPayArgs) -> Option<Call> {
    let InPersonPayArgs {
        amount,
        code,
        account,
        message,
        spend,
        out: OutFileArg { out: None },
    } = pay
    else {
        return None;
    };
    if !plain_spend(spend) {
        return None;
    }
    let (amount, account, message, spend) = (
        amount.clone(),
        account.clone(),
        message.clone(),
        spend.clone(),
    );
    scanned(command, code, move |code| {
        InPersonCommand::Pay(InPersonPayArgs {
            amount,
            code,
            account,
            message,
            spend,
            out: OutFileArg { out: None },
        })
    })
}

/// `in-person receive`: the scanned code is read here when it names a file.
fn in_person_receive(command: &Command, receive: &InPersonReceiveArgs) -> Option<Call> {
    let InPersonReceiveArgs {
        code,
        account,
        message,
        out: OutFileArg { out: None },
    } = receive
    else {
        return None;
    };
    let (account, message) = (account.clone(), message.clone());
    coded(command, code, move |code| {
        InPersonCommand::Receive(InPersonReceiveArgs {
            code,
            account,
            message,
            out: OutFileArg { out: None },
        })
    })
}

pub(super) fn in_person(command: &Command, args: &InPersonArgs) -> Option<Call> {
    let InPersonArgs {
        command: in_person,
        offline,
    } = args;
    if *offline {
        return None;
    }
    match in_person {
        InPersonCommand::Invoice(InPersonInvoiceArgs {
            out: OutFileArg { out: None },
            ..
        })
        | InPersonCommand::Post(_)
        | InPersonCommand::Answer(InPersonAnswerArgs {
            out: OutFileArg { out: None },
            ..
        })
        | InPersonCommand::Answers(_)
        | InPersonCommand::Finalize(_) => Call::command(command),
        InPersonCommand::Send(InPersonSendArgs {
            spend,
            out: OutFileArg { out: None },
            ..
        }) => plain_spend(spend).then(|| Call::command(command))?,
        InPersonCommand::Read(InPersonReadArgs {
            code,
            account,
            spend,
        }) => {
            if !plain_spend(spend) {
                return None;
            }
            let (account, spend) = (account.clone(), spend.clone());
            scanned(command, code, move |code| {
                InPersonCommand::Read(InPersonReadArgs {
                    code,
                    account,
                    spend,
                })
            })
        }
        InPersonCommand::Pay(pay) => in_person_pay(command, pay),
        InPersonCommand::Receive(receive) => in_person_receive(command, receive),
        InPersonCommand::Take(InPersonTakeArgs { file: None, .. }) => Call::command(command),
        InPersonCommand::Take(InPersonTakeArgs {
            file: Some(path), ..
        }) => {
            let path = path.clone();
            Some(Call::read(move || {
                Ok(CliCall::of(Command::InPerson(InPersonArgs {
                    command: InPersonCommand::Take(InPersonTakeArgs {
                        input: vec![files::answer_hex(&path)?],
                        file: None,
                    }),
                    offline: false,
                })))
            }))
        }
        InPersonCommand::Invoice(_) | InPersonCommand::Send(_) | InPersonCommand::Answer(_) => None,
    }
}

pub(super) fn epic1(command: &Command, args: &Epic1Args) -> Option<Call> {
    let Epic1Args {
        command: epic1,
        offline,
    } = args;
    if *offline {
        return None;
    }
    match epic1 {
        Epic1Command::Pay(Epic1PayArgs { spend, .. }) => {
            plain_spend(spend).then(|| Call::command(command))?
        }
        Epic1Command::Address(_)
        | Epic1Command::Link(_)
        | Epic1Command::Read(_)
        | Epic1Command::PostNext(_)
        | Epic1Command::Answers
        | Epic1Command::Restore => Call::command(command),
    }
}

/// `epictx open`: a file or standard input is read here; text given directly is serve's own.
pub(super) fn epictx(command: &Command, args: &EpictxCommand) -> Option<Call> {
    let EpictxCommand::Open(EpictxOpenArgs { input, text }) = args;
    if text.is_some() {
        return Call::command(command);
    }
    let input = input.clone();
    Some(Call::read(move || {
        let text = Some(files::sealed_text(&input)?);
        Ok(CliCall::of(Command::Epictx(EpictxCommand::Open(
            EpictxOpenArgs { input, text },
        ))))
    }))
}

pub(super) fn domain(command: &Command, args: &DomainCommand) -> Option<Call> {
    match args {
        DomainCommand::Show | DomainCommand::Attach => Call::command(command),
        DomainCommand::File(DomainFileArgs { path, relay, force }) => Some(
            Call::ready(CliCall::DomainFile {
                relays: relay.clone(),
            })
            .finish(Finish::DomainFile {
                path: path.clone(),
                force: *force,
            }),
        ),
    }
}
