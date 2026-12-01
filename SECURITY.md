# Security

meshy is a network daemon that lets other machines start work on yours, so security reports are welcome and
taken seriously.

## Reporting a vulnerability

Please report it privately through GitHub: on this repository's **Security** tab, choose **Report a vulnerability**.
Don't open a public issue or pull request for it. Include what an attacker needs (no shared key, the shared key, the
shared key and a pinned name, an approver's key, a local shell), what they gain, and the steps or a test that shows
it. You will get an answer within a week.

Only the latest release and `main` get fixes.

## The model

What meshy defends against, and what it does not, is described in the README under
[Security model](README.md#security-model). In short: the shared key admits members; each workspace's key is pinned
to its name on first contact; every connection is a Noise `XXpsk0` handshake with bounded resources; background
runs are read-only with every other tool call held for an approver's yes; and anyone who holds the shared key is
trusted to send text that a workspace's Claude will read. A report that needs the shared key is still welcome when
it breaks one of the other guarantees: a pin, an approval, the read-only ceiling, the audit, a resource bound, or the
files a run may read.
