//! Operator tool for the FROST Bitcoin vault.
//!
//!   dkg-part1 --dir D --id I --signers N --threshold T
//!   dkg-part2 --dir D --id I --round1-dir R1
//!   dkg-part3 --dir D --id I --round2-dir R2 --ceremony-fingerprint HEX
//!   hatch-sweep --internal-key P --refund R --csv C --txid T --vout V --value-sats S --fee-sats F
//!   sign --public-key-package F --signer ID=SOCKET... --unsigned-tx HEX --prevout HEX...
//!        --max-fee-sats M [--hatch-refund R --csv C --deposit-tx HEX --intent HEX --recipient HEX]

mod ops;

use std::path::Path;
use std::str::FromStr;

use ace_btc_signer::dkg::Identifier;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::{Address, Network, ScriptBuf, TxOut, Txid};
use ops::{Result, SignerLink, SocketLink};

struct Args(Vec<(String, String)>);

impl Args {
    fn parse(raw: &[String]) -> Result<Self> {
        if raw.len() % 2 != 0 {
            return Err("every option takes exactly one value".into());
        }
        raw.chunks(2)
            .map(|pair| match pair[0].strip_prefix("--") {
                Some(name) => Ok((name.to_string(), pair[1].clone())),
                None => Err(format!("unexpected argument {}", pair[0])),
            })
            .collect::<Result<_>>()
            .map(Args)
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    fn opt(&self, name: &str) -> Result<Option<&str>> {
        match self.all(name).as_slice() {
            [] => Ok(None),
            [value] => Ok(Some(value)),
            _ => Err(format!("--{name} given more than once")),
        }
    }

    fn one(&self, name: &str) -> Result<&str> {
        self.opt(name)?.ok_or_else(|| format!("missing --{name}"))
    }

    fn num<T: FromStr>(&self, name: &str) -> Result<T>
    where
        T::Err: std::fmt::Display,
    {
        self.one(name)?
            .parse()
            .map_err(|e| format!("--{name}: {e}"))
    }
}

fn hex32(value: &str) -> Result<[u8; 32]> {
    hex::decode(value)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("expected 32 bytes, got {}", bytes.len()))
}

fn print_vault(internal: &[u8; 32], script: &ScriptBuf) -> Result<()> {
    println!("internal_key={}", hex::encode(internal));
    println!("vault_script_pubkey={}", hex::encode(script.as_bytes()));
    for (name, network) in [("regtest", Network::Regtest), ("mainnet", Network::Bitcoin)] {
        let address = Address::from_script(script, network).map_err(|e| e.to_string())?;
        println!("{name}_address={address}");
    }
    Ok(())
}

fn run(command: &str, args: &Args) -> Result<()> {
    match command {
        "dkg-part1" => {
            for public in ops::dkg_part1(
                Path::new(args.one("dir")?),
                args.num("id")?,
                args.num("signers")?,
                args.num("threshold")?,
            )? {
                println!("broadcast={}", public.display());
            }
        }
        "dkg-part2" => {
            let (paths, fingerprint) = ops::dkg_part2(
                Path::new(args.one("dir")?),
                args.num("id")?,
                Path::new(args.one("round1-dir")?),
            )?;
            for path in paths {
                println!("round2_package={}", path.display());
            }
            // Compare with every other participant over a channel the relay does
            // not control before any round-2 package is handed out; dkg-part3
            // takes the agreed value.
            println!("ceremony_fingerprint={}", hex::encode(fingerprint));
        }
        "dkg-part3" => {
            let public = ops::dkg_part3(
                Path::new(args.one("dir")?),
                args.num("id")?,
                Path::new(args.one("round2-dir")?),
                &hex32(args.one("ceremony-fingerprint")?)?,
            )?;
            print_vault(
                &ops::internal_key(&public)?,
                &ops::vault_script_pubkey(&public)?,
            )?;
        }
        "hatch-sweep" => {
            let internal = hex32(args.one("internal-key")?)?;
            let txid = Txid::from_str(args.one("txid")?).map_err(|e| e.to_string())?;
            let (tx, prevout) = ops::hatch_sweep(
                &internal,
                &hex32(args.one("refund")?)?,
                args.num("csv")?,
                txid,
                args.num("vout")?,
                args.num("value-sats")?,
                args.num("fee-sats")?,
            )?;
            println!(
                "hatch_script_pubkey={}",
                hex::encode(prevout.script_pubkey.as_bytes())
            );
            println!(
                "vault_script_pubkey={}",
                hex::encode(tx.output[0].script_pubkey.as_bytes())
            );
            println!("prevout={}", hex::encode(serialize(&prevout)));
            println!("unsigned_tx={}", hex::encode(serialize(&tx)));
        }
        "sign" => {
            let public = ops::read_public_key_package(Path::new(args.one("public-key-package")?))?;
            let mut signers: Vec<(Identifier, Box<dyn SignerLink>)> = Vec::new();
            for entry in args.all("signer") {
                let (id, socket) = entry.split_once('=').ok_or("--signer takes ID=SOCKET")?;
                let id: u16 = id.parse().map_err(|e| format!("--signer {entry}: {e}"))?;
                signers.push((
                    Identifier::try_from(id).map_err(|e| e.to_string())?,
                    Box::new(SocketLink::connect(socket)?),
                ));
            }
            let prevouts = args
                .all("prevout")
                .into_iter()
                .map(|encoded| {
                    deserialize::<TxOut>(&hex::decode(encoded).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())
                })
                .collect::<Result<Vec<_>>>()?;
            // A hatch sweep also names its peg-in, intent and recipient, which the signers check.
            let hatch = match args.opt("hatch-refund")? {
                Some(refund) => Some(ops::HatchSweep {
                    refund_xonly: hex32(refund)?,
                    csv_delta: args.num("csv")?,
                    deposit_raw_tx: hex::decode(args.one("deposit-tx")?).map_err(|e| e.to_string())?,
                    intent: hex32(args.one("intent")?)?,
                    recipient: hex32(args.one("recipient")?)?,
                }),
                None => None,
            };
            let unsigned_tx = hex::decode(args.one("unsigned-tx")?).map_err(|e| e.to_string())?;
            let signed = ops::sign_transaction(
                &public,
                &mut signers,
                &unsigned_tx,
                &prevouts,
                hatch.as_ref(),
                args.num("max-fee-sats")?,
            )?;
            println!("{}", hex::encode(serialize(&signed)));
        }
        _ => return Err(format!("unknown command {command}")),
    }
    Ok(())
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let result = match raw.split_first() {
        Some((command, rest)) => Args::parse(rest).and_then(|args| run(command, &args)),
        None => Err("usage: ace-btc-vault-tool <dkg-part1|dkg-part2|dkg-part3|hatch-sweep|sign> [--option value]...".into()),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
