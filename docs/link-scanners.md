# Verification links and mail scanners

Decision for launch (Task 4.4.7): **opening the link with GET consumes it.** There is no confirm button.

## The risk

`GET /api/v1/links/verify/<token>` marks the verification `verified` the first time it is opened.
Some mailboxes, mostly corporate ones with link protection (a security gateway, "safe links",
antivirus), open every link in an incoming mail with a GET request before the person sees the mail.
For such a mailbox the scanner uses the link up, and the address is marked verified without the
person having clicked anything.

What the people involved see:

* the customer's program: a verification that is `verified` although nobody clicked;
* the person who then clicks: the "This link has already been used" page (HTTP 409 `already_verified`),
  which asks them to go back to the website for a new link;
* if the scanner only sends `HEAD`, nothing happens: `HEAD` is answered `405` and never consumes the link.

Browser-like `Accept` headers do not tell a scanner from a person, so the server cannot filter them out.

## What to recommend to customers

* Use **OTP** (`/otp/send`, `/otp/verify`) when your users may have corporate or protected mailboxes.
  A code is typed by a person, so a scanner cannot use it up.
* Use **links** for consumer mailboxes, or accept that a small share of links may arrive already used.
* If a person reports "link already used", send a new one with `/links/send`; the old token stays dead.
* A link proves that the mail reached something that opens links, not necessarily that the person did.
  For high-value actions (password change, payment) prefer OTP.

## Not done (Later L.2)

A confirm page (GET shows a button, POST consumes) would stop scanners, at the cost of one more
click, a new POST route and a form on the result pages (which deliberately have none today).
Build it when corporate mailboxes become a real use case.

This text is to be carried into the API docs of Task 6.3.1.
