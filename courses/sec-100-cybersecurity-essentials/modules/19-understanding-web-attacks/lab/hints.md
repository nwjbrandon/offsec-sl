# Hint sheet - SEC-100 Module 19

Nudges only, in increasing strength. No full solutions - those live in
`../answers/README.md`. Try an exercise, get stuck, read ONE hint, try again.

## General

- Open your browser's developer tools with **F12** and keep the **Network** tab
  open the whole time. Watch which request fires when you click something, and
  what status code comes back.
- Right-click any request in the Network tab -> **Copy as cURL** to replay or
  edit it in a terminal with `curl`.
- Juice Shop confirms success itself: when you solve one of its built-in
  challenges it shows a green "Challenge solved" toast, and the **Score Board**
  lights that challenge up. `check.py` reads the same data.

## Exercise 1 - observe and tamper

- The login lives under **Account -> Login**. Watch the Network tab while you
  submit a wrong password. What **method** is used? What **status code** comes
  back? Where does the app store the token it gets on success (look in
  Application -> Local Storage)?

## Exercise 2 - reflected / DOM XSS

- Use the **search** box (the magnifying glass, top right). Whatever you type
  ends up reflected on the results page.
- A plain `<script>` tag often will not run when inserted this way. Think about
  an HTML tag that the browser runs *as it loads*, such as one that points at a
  `javascript:` URL. Payload **shape** (fill in the blank yourself):
  `<iframe src="javascript:alert(` ... `)">`.
- The success marker is literally an `alert` pop-up appearing.

## Exercise 3 - SQLi login bypass

- Target the **email** field of the login form. The password can be anything.
- You are trying to make the `WHERE` clause always true and comment out the
  rest. Recall from `content.md`: `' OR 1=1 --`. Mind the space after `--`.
- Success = you are logged in (an account email shows under the account menu)
  without knowing any password.

## Exercise 4 - IDOR (another user's basket)

- First log in (the SQLi from Ex 3 is fine). After login, open a product and
  add it to your basket, then watch the request to `/rest/basket/<id>`.
- Your basket has an id. What happens if you request a **different** id? Replay
  the `GET /rest/basket/<id>` with `curl`, reusing your `Authorization: Bearer`
  token but changing the number.

## Exercise 5 - broken access control (Score Board)

- The Score Board is not linked in the menu, but it is still served. Think about
  guessable routes. The app is an Angular single-page app, so routes come after
  the `#`. Try a route whose name describes a board of scores.

## Exercise 6 - security misconfiguration

- Compare `curl -I http://127.0.0.1:3000/` against the OWASP "secure headers"
  list - which ones are missing?
- To provoke a verbose error, send input of the **wrong type** where the app
  expects something specific (for example a parameter that should be a number,
  or malformed JSON). Watch for a `500` and read what the body leaks.

## Exercise 7 - capstone

- No new trick. Chain Ex 3 -> Ex 4, then write up every finding from Ex 2-6 in
  the four-part shape (what / example / impact / fix) and tag each with its
  OWASP 2021 category. Use the table in `content.md`.
