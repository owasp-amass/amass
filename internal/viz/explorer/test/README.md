# Explorer browser tests

These tests open the explorer page in a headless browser and use it as a
person does: they click, type and read what the page shows.

- The page's own files are served as they are (`../explorer.html`,
  `../explorer.js`, `../explorer.css` and the bundled graph library), under
  the Content-Security-Policy the server sends (read from
  `../../explorer.go`).
- Nothing else runs. `harness.js` answers the page's `/api/` requests from a
  small made-up graph and records each request, so a test can change one
  answer and check what the page asked for or posted.
- A test fails on any console error, uncaught error or request the policy
  refuses, besides what it checks itself.

## Running them

```sh
cd internal/viz/explorer/test
npm ci
npx playwright install chromium
npx playwright test
```

`npx playwright test owners` runs one file; `--headed` shows the browser;
`--debug` steps through a test. CI runs them on every push (the `explorer`
workflow).

## Adding a test

- Change the explorer, then add or change a test for what a person sees.
- A new `/api/` request needs an answer: a default in `World.answer`
  (`harness.js`) when most tests need it, or `world.answers.<request>` in
  the test that does.
- Keep the answers shaped as the server writes them (the JSON of
  `internal/explore` and `internal/ai/mcp/explore_*.go`). Names are made up
  or reserved (`acme.example`, documentation address ranges), as in every
  other test.
