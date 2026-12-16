# Scenario: Meadowlark Community Library

*Fictional organisation. Any resemblance to a real library is coincidental.*

Meadowlark Community Library is a mid-sized public library that has gone mostly digital
over the past few years. You have just been hired as its first (part-time) security
person. The director hands you the following picture of how the place runs and asks you to
"figure out what we should worry about and in what order."

## What the library runs

- A **public website** (`meadowlark.example`) where members browse the catalogue, reserve
  books, and log in to their accounts. It is hosted on a single server in the back office
  and reachable from the internet.
- A **member database** behind the website holding names, home addresses, email addresses,
  borrowing history, and hashed account passwords for about 40,000 members.
- A **payment page** where members pay fines by card. Card processing is handled by an
  external provider, but the page itself runs on the library's web server.
- **Staff workstations** — twelve Windows PCs at the circulation and reference desks, all
  logged in with a single shared "frontdesk" account that never logs out.
- A **catalogue/lending server** on the internal network that tracks which physical books
  are checked out. If it goes down, staff cannot check books in or out at all.
- **Public-access PCs** — eight computers in the reading room that anyone can walk up and
  use for web browsing and printing.
- The **Wi-Fi network**, which is a single flat network: the public Wi-Fi, the public PCs,
  the staff workstations, and the servers are all on the same subnet with no separation.
- **Nightly backups** of the member database — except the backup job has been failing
  silently for the last three weeks and nobody noticed.

## What you already know about the environment

- The web server software has not been patched in over a year.
- Staff have never had any security training. Several have mentioned clicking links in
  emails "to see what they do."
- The shared frontdesk account's password is written on a sticky note under the keyboard
  and is the same on all twelve machines.
- There is no logging or monitoring of any kind; if something happened, no one would know
  unless a service visibly broke.
- The server room is a converted supply closet. The door has a lock, but it is usually
  propped open because the room gets hot.

## Your job (see `README.md` for the graded exercises)

Use the vocabulary and models from the module to turn this messy picture into a clear,
prioritised understanding of the library's security: list the assets, map threats and
vulnerabilities, classify example incidents, sort the controls, and produce a short threat
model the director could actually act on.
