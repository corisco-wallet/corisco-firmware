# Architecture: receiving, sending and signing

How a payment moves through the system: what the phone app does, what
crosses BLE, and what the ESP32 signer does with it. App-side paths refer
to the [corisco-android-app repo](https://github.com/corisco-wallet/corisco-android-app).

## Overview

```mermaid
flowchart LR
    subgraph Phone["Corisco app"]
        SDK["Spark SDK"] <--> Signer["BleHardwareSigner"]
    end
    subgraph HW["ESP32 signer"]
        BLE["ble.rs (GATT)"] <--> Core["crypto-core (FROST / BIP32)"]
        Core <--> Keys["Keys (RAM only)"]
    end
    Net["Spark Operators / Lightning"]

    Signer <-- "BLE (bonded, encrypted)" --> BLE
    SDK <-- "gRPC" --> Net
```

**Private key material never leaves the ESP32.** The phone only holds
public keys and, per signing operation, a signature share it forwards to
the Spark network. Keys live in the device's RAM, unlocked from a
PIN-encrypted seed blob at boot. `BleHardwareSigner` implements the SDK's
`SparkSigner` entirely by asking the device; it has no local-key fallback.

The phone must have a bonded BLE connection (passkey shown on the device
screen) before any flow below can run.

## Login

Each connection starts locked. Until the user taps **Allow** on the device,
it only answers `GetDeviceInfo`; even the wallet's public key needs an
approved login. The device enforces this, so an app can't skip it. Blind
signing doesn't affect it, and there's no setting to turn it off. The rules
are in `corisco-protocol/src/login.rs`.

- The app sends `ConfirmLogin` each time the user selects a wallet. This starts a
  new session, because the phone can keep the BLE link open after the app
  disconnects. The answer is `LoginResult`.
- Apps that predate `ConfirmLogin` still work: their first wallet request
  triggers the prompt and is held until the user answers. If refused, it
  gets an `Error`.
- One approval covers the rest of the session. Rejecting, or not
  answering within 60 seconds, refuses everything without asking again until
  the phone reconnects.
- Disconnecting or logging in again ends the session: open prompts close, and
  an approved payment or an allowed unchecked claim no longer counts. Prompts
  and replies belong to a session, not a BLE connection handle, because handles
  are reused. A late answer can't approve a new session, and leftover work is
  dropped.

**Limits:** the device can't tell which app on the phone is asking. Apps can
share a BLE link, so another app on the phone could use an approved one. The
login doesn't replace confirming payments on the device.

## Receiving

Once logged in, receiving needs no tap on the device if Spark's service provider
sent the coins, which is how Lightning payments arrive.

1. The app creates an invoice through the SDK (no signer involved).
2. When a payment arrives, the app claims it. The SDK's own auto-claim is
   disabled so every claim has a known call site.
3. For each coin (Spark calls them leaves) the app sends `ClaimLeaf` with the
   sender's signature. The device checks that the provider signed this
   transfer before it answers.
4. The refund transactions of the claimed coin are signed with `SignTx`. They
   pay the device's own key, so they need no approval.

If the device can't tell who sent a coin, `ClaimLeaf` answers `Error` and the
app can use `SubtractAndSplitSecretWithProofs` instead. The device then asks
**Receive unchecked?**, once per login and also with blind signing on. A hacked
phone could use such a claim to work out the key of a coin you already have, and
spend it without the device from then on. Declining refuses every unchecked
claim. Either answer lasts until the next login, or until blind signing is
turned on or off. Without an answer the prompt closes after 60 seconds, and
unchecked claims are refused for two minutes before one can ask again.
Otherwise the SDK's retries would fill the device with prompts.

## Sending

With blind signing off, one tap covers a payment, and the device checks every
signature against what the user approved.

1. The app sends `ApprovePayment` with the invoice, the highest fee, the most it
   may swap for change and, only if the invoice has no amount, the amount.
2. The device reads the invoice itself and shows the amount, the highest fee,
   the swap limit if there is one, the 12 letters that follow `pp5` in the
   invoice, and the payee's note. Not answering within 60 seconds counts as
   declining.
3. After the tap, the app sends each transaction with `SignTx`. The device
   works out the hash to sign, so it knows what it signs.

`SignTx` only signs a transaction that:

- keeps the money in the same coin (renewals);
- pays the coin's own key on the device (claims);
- pays the approved invoice. Each coin counts once and in full, and together
  they can't pass the amount plus the highest fee; or
- swaps coins with the provider while a payment is approved, to get coins of the
  right size. These are counted apart from the payment, also once and in full,
  and can't pass the swap limit the user saw.

Anything else is refused, as is a transaction that loses more than 955 sats to
fees. An approval lasts 10 minutes, belongs to one login and is replaced by the
next one. The rules are in `corisco-policy/src/payment.rs`.

**Comparing the invoice:** the letters after `pp5` are the payment hash, which
decides who can take the money. The device can't check who signed an invoice, so
any other part, its ending included, could be copied into a forged one. Compare
them with the payee's screen, not with the phone.

**Limits:** the device can't check that swapped coins come back. Swaps use an
adaptor signature, but a hacked phone can turn that into an ordinary one and
give the provider up to the swap limit for nothing. `SignTx` takes transactions
with one input, so it can't sign withdrawals to a Bitcoin address. Coin swaps
the SDK makes in the background, with no payment approved, are refused.

## Blind signing

Blind signing (Options > Signing) is **on** by default while confirmation
prompts are in beta, and is stored in NVS. When on, the device signs whatever
transaction the phone sends, without prompts or checks. It is only as safe as
the phone. Only claims are still checked, or asked about (see
[Receiving](#receiving)): with a key from an unchecked claim, a hacked phone
could keep spending that coin after blind signing is turned off.

## Older apps and firmware

The app and the device are updated at different times, so every combination has
to work. New requests are only ever added, and the old ones keep working.

| App | Firmware | Blind signing on | Blind signing off |
|---|---|---|---|
| Sends the new requests | Has them | No taps, except **Receive unchecked?** for coins the provider didn't send | One tap per payment, every signature checked, and the same **Receive unchecked?** |
| Sends the new requests | v0.1.6 or older | No taps | One tap per signature, as before |
| Older | Has the new requests | **Receive unchecked?** once per login | One tap per signature, marked "Not checked by this device", and **Receive unchecked?** once per login |

Firmware v0.1.6 and older answers a request it doesn't know with `Error`. The
app can check `firmware_version` from `GetDeviceInfo`, or fall back when it gets
that `Error`. Don't bump `PROTOCOL_VERSION` for an added request: released apps
refuse to work with a higher one.

`Sign`, the request older apps use, only carries a hash. The amount and
destination it shows come from the phone, so the device can't check them:

- The app marks spends with `requires_confirmation: true`, and each one prompts.
- It can't skip a prompt by sending `false`: the device also has to have seen
  that coin being claimed through `SubtractAndSplitSecretWithProofs`, after the
  latest login, in the last 10 minutes and with blind signing off.

On decline the device returns an error and signs nothing.

## Requests at a glance

Everything except `GetDeviceInfo` also needs an approved login (see [Login](#login)).

| Request | Confirmation |
|---|---|
| `ApprovePayment` | Prompts; approved without a prompt when blind signing is on |
| `SignTx` | None: signs only what the rules in [Sending](#sending) allow. No rules when blind signing is on |
| `ClaimLeaf` | None: needs the provider's signature, also when blind signing is on |
| `Sign` | Prompts unless the leaf was claimed on this device and the app sent `false` (and never when blind signing is on, the default) |
| `Commit`, `GetLeafPublicKey`, `GetIdentityPublicKey`, `GetDepositPublicKey` | None (no fund-moving signature) |
| `SignEcdsaIdentity` | None (auth signatures, not a leaf spend) |
| `SignSchnorrIdentity` | Always refused: no app uses it, and the identity key can also take the refund of an unfinished payment |
| `SubtractAndSplitSecretWithProofs` | Prompts once per login, also when blind signing is on, and again when that setting changes |
| `SubtractSplitAndEncrypt` | None: only swaps a coin's key for a random one, and only the provider can read the new key |
| `DecryptEciesToPublicKey` | None (only answers a public key) |
| `GetDeviceInfo` | None (model id/name, firmware and protocol version; v0.1.3 and older answer `Error`) |
| `ConfirmLogin` | Always prompts, unless a login is already waiting or was refused on this connection |

Wire framing, the deferred-work design and stack-size constraints are
documented in the module comments of `firmware-core/src/ble.rs`.
