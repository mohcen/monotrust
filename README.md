# monotrust

Trusted browsers and sign-in signals for Keycloak (26.7+). The second factor is asked when it is needed, not on every login.

## What it adds

| Provider | Where | Does |
|---|---|---|
| `monotrust-device` | browser flow, last step | remembers the browser, offers to trust it, mails the user about a new one |
| `monotrust-check` | condition in a conditional subflow | true when a signal is found |
| `monotrust-leaked` | password policy "Not in a known leak" | refuses passwords from known data leaks |

Users see their browsers in the account console under Signing in and can remove them there. Every setting is explained on the step itself in the admin console.

[examples/realm.json](examples/realm.json) is a complete realm to import and try.

## Flow

```
cookie                                   alternative
forms                                    alternative
  password                               conditional
    Condition - Level of Authentication  1
    Username Password Form
  step-up                                conditional
    Condition - Level of Authentication  2
    OTP Form
  when needed                            conditional
    Condition - user configured
    Condition - monotrust signals
    OTP Form
  monotrust: browser                     required
```

Keep `monotrust: browser` outside of the second factor subflow, otherwise users without a second factor get stuck. The question "Trust this browser?" only comes after a real second factor: OTP, passkey, recovery code or a [monotify](https://github.com/mohcen/monotify) code.

## Signals

| Signal | Found when |
|---|---|
| `untrusted-browser` | the browser is not trusted, or the trust is too old |
| `new-browser` | this user never signed in with it |
| `new-network` | none of the user's browsers was last seen in this network (/24, IPv6 /64) |
| `new-country` | the same for the country from a proxy header |
| `failed-logins` | too many wrong passwords before this login, needs brute force detection |
| `listed-network` | the address is in your own list |

The condition is true when at least one selected signal is found. The default is `untrusted-browser` and `failed-logins`. Broken settings count as a signal and are logged. With `listed-network` and the step Deny access you can block networks.

Behind a proxy set `KC_PROXY_HEADERS`, otherwise every login has the address of the proxy. Only use the country header if the proxy always sets or removes it.

## Trust

- Trust ends after 30 days, after a password change or reset, after a second factor is removed, and when an admin signs the user out or sets a not-before date.
- The cookie holds a random token, Keycloak stores only its hash. Each user of a shared browser has an own cookie.
- A client can set `monotrust.days` to accept only younger trust. `0` never accepts it.
- The first browser of a user is recorded without a mail, so nobody gets one when you roll this out.

Single sign-on skips the flow. An app that always needs the second factor has to ask for the level: map `strong` to `2` in the realm's ACR to LoA mapping and set Minimum ACR Value to `strong` on the client, like `bank` in the example.

## Leaked passwords

The policy sends the first five characters of the SHA-1 hash to the [Pwned Passwords](https://haveibeenpwned.com/API/v3#PwnedPasswords) service, never the password. The number is how often a password must have been seen. Nothing is sent until you add the policy to a realm.

| Option | Default | |
|---|---|---|
| `KC_SPI_PASSWORD_POLICY__MONOTRUST_LEAKED__URL` | `https://api.pwnedpasswords.com/range/` | for an own mirror |
| `KC_SPI_PASSWORD_POLICY__MONOTRUST_LEAKED__TIMEOUT_MS` | 2000 | |
| `KC_SPI_PASSWORD_POLICY__MONOTRUST_LEAKED__FAIL_CLOSED` | false | refuse the password when the service is down |

## Events and metrics

- `UPDATE_CREDENTIAL` with `credential_type=trusted-device` and `monotrust_device=first|new` for a new browser, `monotrust_trusted=true` when it is trusted
- `LOGIN` has `monotrust_device`, `monotrust_trusted` and `monotrust_signals`. They are missing when the user had to finish a required action first.
- Counters `monotrust.logins`, `monotrust.offers`, `monotrust.alerts` and `monotrust.passwords`

[monoflow](https://github.com/mohcen/monoflow) can react to them, see [examples/workflows.json](examples/workflows.json).

## With the other providers

- [monotify](https://github.com/mohcen/monotify): its codes count as a second factor, and it sends the mails with its fallback
- [monotheme](https://github.com/mohcen/monotheme): styles the page and the mail per app
- [monogate](https://github.com/mohcen/monogate): sign-up rules and access per app

All of them are optional.

## Build

```bash
mvn package
```

Copy `target/monotrust.jar` to `/opt/keycloak/providers/` and run `kc.sh build`.

## License

Apache License 2.0
