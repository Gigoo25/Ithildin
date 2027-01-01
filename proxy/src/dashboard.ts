// The local dashboard: one page, polling /dashboard/activity (events.ts). A
// bar on top says whether anything leaked; below it, sessions and filters on
// the left, one card per request in the middle, and the request as sent on
// the right.
// It is a string in a module because the package copies only src/*.ts.
//
// Every value on the page reaches the DOM through textContent. Stand-ins, tool
// names and guard notices come from content the proxy does not control, so
// none of it is ever parsed as HTML.

import { IMAGE_NOTICE, INVENTORY_NOTICE, WITHHELD_NOTICE } from "./redact.ts";
import { BODY_BYTES_MAX } from "./requests.ts";

export const DASHBOARD_PATH = "/dashboard";
export const ACTIVITY_PATH = "/dashboard/activity";
export const REQUESTS_PATH = "/dashboard/requests";
export const REQUEST_PATH = "/dashboard/request";

// No network but this origin, and no markup from anywhere else.
export const DASHBOARD_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
  "img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'";

// A crescent moon and a star on the page's dark blue. Inline, so the browser
// never asks the proxy for /favicon.ico, which it would refuse and log.
const FAVICON_SVG =
  "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'>" +
  "<rect width='64' height='64' rx='12' fill='#1d2432'/>" +
  "<mask id='cut'><rect width='64' height='64' fill='#fff'/>" +
  "<circle cx='36' cy='36' r='15' fill='#000'/></mask>" +
  "<circle cx='27' cy='38' r='19' fill='#d3dcea' mask='url(#cut)'/>" +
  "<polygon points='" +
  "46.0,9.0 47.6,16.1 53.8,12.2 49.9,18.4 " +
  "57.0,20.0 49.9,21.6 53.8,27.8 47.6,23.9 " +
  "46.0,31.0 44.4,23.9 38.2,27.8 42.1,21.6 " +
  "35.0,20.0 42.1,18.4 38.2,12.2 44.4,16.1" +
  "' fill='#d3dcea'/></svg>";
const FAVICON = "data:image/svg+xml," + encodeURIComponent(FAVICON_SVG);
// The same, with a red mark: the tab shows it while a leak has been found.
const FAVICON_ALERT =
  "data:image/svg+xml," +
  encodeURIComponent(
    FAVICON_SVG.replace(
      "</svg>",
      "<circle cx='50' cy='50' r='12' fill='#ff6b5e' stroke='#1d2432' stroke-width='3'/></svg>",
    ),
  );

export const DASHBOARD_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ithildin</title>
<link id="icon" rel="icon" href="${FAVICON}">
<style>
  :root {
    color-scheme: dark light;
    --bg: #1d2432; --panel: #252e40; --head: #2d3850; --edge: #3c485e; --soft: #ffffff14;
    --ink: #e9eef6; --dim: #aab5c7; --silver: #d3dcea;
    --masked: #8fb8ff; --masked_bg: #8fb8ff26;
    --swapped: #7fd9b9; --swapped_bg: #7fd9b926;
    --alert: #ffab9c; --alert_bg: #ffab9c26;
    --quiet: #c5cedc; --quiet_bg: #ffffff1a;
    --find: #f2d36b; --find_bg: #f2d36b40;
    --mono: ui-monospace, monospace;
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #ebe9e4; --panel: #f6f5f1; --head: #e4e1da; --edge: #0000002e; --soft: #0000001a;
      --ink: #292826; --dim: #5a5750; --silver: #4a4843;
      --masked: #17469a; --masked_bg: #17469a1f;
      --swapped: #0b5f4a; --swapped_bg: #0b5f4a1f;
      --alert: #962718; --alert_bg: #9627181f;
      --quiet: #44413b; --quiet_bg: #0000001a;
      --find: #8a6400; --find_bg: #f2c94c66;
    }
  }
  * { box-sizing: border-box; }
  body {
    font: 14px/1.45 system-ui, sans-serif; color: var(--ink); background: var(--bg);
    margin: 0; height: 100vh; display: flex; flex-direction: column;
  }
  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-thumb { background: var(--edge); border-radius: 4px; }
  button { font: inherit; color: inherit; }
  :focus-visible { outline: 2px solid var(--masked); outline-offset: 2px; }
  [hidden] { display: none !important; }

  /* The bar: is the proxy up, and did anything leak. */
  #bar {
    display: flex; align-items: center; gap: 22px; padding: 8px 20px;
    border-bottom: 1px solid var(--edge); box-shadow: 0 1px 0 var(--soft);
  }
  .brand { flex: none; }
  h1 {
    margin: 0 0 2px; font: 600 16px/1.2 system-ui, sans-serif; color: var(--silver);
  }
  h1 a { color: inherit; text-decoration: none; display: inline-block; line-height: 24px; }
  #state { display: flex; align-items: center; gap: 6px; color: var(--dim); font-size: 11px; }
  #state::before {
    content: ''; width: 9px; height: 9px; border-radius: 50%; background: var(--dim);
  }
  #state.up::before { background: var(--swapped); }
  #state.down { color: var(--alert); }
  #viewer.stale, #sessions.stale { opacity: .55; }
  #state.down::before { background: var(--alert); }
  #verdict {
    flex: 1; min-width: 0; padding-left: 22px; border-left: 1px solid var(--edge);
  }
  #verdict b { display: block; font-size: 16px; font-weight: 600; }
  #verdict span { color: var(--dim); font-size: 12px; }
  #verdict.ok b { color: var(--silver); }
  #verdict.unwatched b { color: var(--dim); }
  #verdict.bad b { color: var(--alert); }
  .small {
    background: none; color: var(--dim); border: 1px solid var(--edge);
    border-radius: 3px; padding: 3px 8px; min-height: 24px; font-size: 12px; cursor: pointer;
  }
  .small:hover { color: var(--ink); }

  main {
    flex: 1; min-height: 0; display: grid; gap: 0;
    grid-template-columns: var(--side, 290px) 6px minmax(0, 1fr);
  }
  /* The handle between the sessions and the conversation: drag it, or focus
     it and use the arrow keys. */
  #grip { cursor: col-resize; overflow: hidden; border-left: 1px solid var(--edge); }
  #grip:hover, #grip.on { background: var(--soft); }
  #grip:focus-visible {
    background: var(--soft); outline: 2px solid var(--masked); outline-offset: -2px;
  }
  main > * { min-height: 0; overflow-y: auto; }
  h2 {
    display: flex; align-items: center; gap: 8px; margin: 18px 0 6px;
    font-size: 12px; font-weight: 600; color: var(--silver);
  }
  h2::after { content: ''; flex: 1; border-top: 1px solid var(--edge); }
  /* Every section of the left column folds the same way, and remembers it. */
  .section summary { padding: 4px 0; min-height: 24px; }
  .section summary h2 { cursor: pointer; margin: 14px 0 2px; }
  .section summary:hover h2 { color: var(--ink); }
  .chev { order: 1; font-size: 10px; color: var(--dim); }
  .chev::before { content: '\\25be'; }
  .section:not([open]) .chev::before { content: '\\25b8'; }
  .section:not([open]) h2 { color: var(--dim); }

  /* Left: sessions, what to show, and the totals. */
  #side { padding: 0 14px 14px; }
  .pick {
    display: flex; align-items: baseline; gap: 6px; width: 100%; text-align: left;
    background: none; border: 0; border-radius: 4px; padding: 4px 8px; cursor: pointer;
  }
  .pick:hover { background: var(--soft); }
  .pick.on { background: var(--head); color: var(--silver); box-shadow: inset 2px 0 var(--silver); }
  .pick small { color: var(--dim); font: 11px var(--mono); }
  .kind { display: grid; grid-template-columns: 1fr auto; gap: 0 8px; font-size: 12px; }
  .kind i {
    grid-column: 1 / -1; height: 3px; margin: 2px 0 6px; border-radius: 2px;
    background: var(--masked); opacity: .7;
  }
  #fold_numbers dl { margin-top: 10px; }
  /* The totals, in three groups: busy, what it changed, what got through. */
  #numbers { display: flex; flex-direction: column; gap: 14px; margin-top: 12px; }
  #numbers .group h3 {
    margin: 0 0 6px; font-size: 11px; font-weight: 600; color: var(--dim);
  }
  #numbers .group h3::after {
    content: ''; display: block; margin-top: 4px; border-top: 1px solid var(--soft);
  }
  #numbers .group dl { margin-top: 0; }
  #num_masking #kinds { margin-bottom: 8px; }
  dl { display: grid; grid-template-columns: 1fr auto; gap: 3px 8px; margin: 0; font-size: 12px; }
  dt { color: var(--dim); }
  dd { margin: 0; text-align: right; }

  /* Middle: one card per request. */
  /* Main: the picked session, and its conversation as the provider saw it. */
  #center { display: flex; flex-direction: column; overflow: hidden; }
  #session_head { padding: 14px 18px 0; }
  #session_title {
    margin: 0; font: 600 17px/1.25 system-ui, sans-serif; color: var(--silver);
  }
  #session_note { margin: 4px 0 0; color: var(--dim); font-size: 12px; }
  #session_note .leaks { color: var(--alert); font-weight: 600; }
  #alerts { margin-top: 8px; }
  .alert {
    display: flex; gap: 8px; align-items: baseline; font-size: 12px; color: var(--alert);
    padding: 3px 8px; border-left: 2px solid var(--alert); background: var(--alert_bg);
    margin-bottom: 3px; border-radius: 0 3px 3px 0;
  }
  .alert .when, .other_line .when { color: var(--dim); font: 11px var(--mono); flex: none; }
  .alert b { flex: none; }
  .other_line { display: flex; gap: 10px; margin-bottom: 4px; }
  /* One row whatever the request holds: wrapping as the legend and the note
     changed moved the conversation under the reader. */
  .find { display: flex; gap: 10px; align-items: center; padding: 10px 18px; }
  .find #legend { flex: 0 1 auto; min-width: 0; flex-wrap: nowrap; overflow-x: auto; }
  .find .key { white-space: nowrap; }
  .alert .more {
    margin-left: auto; flex: none; padding: 2px 8px; min-height: 24px; font-size: 11px;
  }
  input[type=search] {
    flex: 1; min-width: 160px; background: var(--panel); color: var(--ink);
    border: 1px solid var(--edge); border-radius: 4px; padding: 4px 10px;
    font: 13px system-ui, sans-serif;
  }
  .count { color: var(--dim); font-size: 12px; white-space: nowrap; }
  .pick.session { align-items: center; }
  .pick .label { display: flex; flex-direction: column; min-width: 0; flex: 1; }
  .pick .title { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  mark {
    background: var(--masked_bg); color: var(--ink); outline: 1px solid var(--masked);
    border-radius: 2px; padding: 0 1px;
    box-decoration-break: clone; -webkit-box-decoration-break: clone;
  }
  /* One look per meaning, everywhere: masked values blue, what was held back
     red, search hits gold. The mark a click went to pulses once. */
  mark[data-type=held], .key.held mark {
    background: var(--alert_bg); color: var(--alert); outline-color: var(--alert);
  }
  mark[data-type=found] { background: var(--find_bg); outline-color: var(--find); }
  /* What leaked, read out of the body the page already shows. */
  mark[data-type=leak], .key.leak mark {
    background: var(--alert); color: var(--bg); outline-color: var(--alert);
  }
  @keyframes pulse {
    from { box-shadow: 0 0 0 5px var(--masked_bg); }
    to { box-shadow: 0 0 0 0 transparent; }
  }
  mark.at { animation: pulse 1.4s ease-out; }
  /* A stand-in the model used, that came back to it as the real value. */
  mark[data-back]::after { content: ' \\21a9'; color: var(--swapped); font-weight: 600; }
  .key.back mark { background: var(--masked_bg); }
  .key.back mark::after { content: ' \\21a9'; color: var(--swapped); }
  #legend { display: flex; flex-wrap: wrap; gap: 4px 14px; }
  .key {
    background: none; border: 0; padding: 2px 4px; min-height: 24px; cursor: pointer;
    color: var(--dim); font-size: 12px;
  }
  .key:hover, .key.on { color: var(--ink); }
  .key.on { outline: 1px solid currentColor; }
  .key mark { padding: 0 5px; font: 600 11px var(--mono); }
  .badge {
    flex: none; align-self: center;
    margin-left: 8px; padding: 0 6px; border-radius: 8px; font: 600 10px/16px var(--mono);
    background: var(--masked_bg); color: var(--masked);
  }
  .badge.held { background: var(--alert_bg); color: var(--alert); }
  .badge.back { background: var(--swapped_bg); color: var(--swapped); }
  .flag {
    margin: 0 0 6px; padding: 3px 8px; font-size: 12px; font-weight: 600; color: var(--alert);
    background: var(--alert_bg); border-left: 2px solid var(--alert); border-radius: 0 3px 3px 0;
  }
  /* A leak named anywhere goes to its message on a click; the flag pulses. */
  .go, .badge.held { cursor: pointer; }
  .alert.go:hover { outline: 1px solid var(--alert); }
  @keyframes pulse_alert {
    from { box-shadow: 0 0 0 5px var(--alert_bg); }
    to { box-shadow: 0 0 0 0 transparent; }
  }
  .flag.at, .step.at, .sub.at > summary, mark[data-type=leak].at {
    animation: pulse_alert 1.4s ease-out;
  }
  .empty { color: var(--dim); padding: 24px 0; text-align: center; }
  .empty b { display: block; color: var(--silver); font-size: 15px; }

  /* Whose conversation: the session's own agent, or one it started. */
  #agents { display: flex; gap: 6px; margin-top: 8px; padding: 3px; overflow-x: auto; }
  .agent {
    flex: none; max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  .view.on { color: var(--silver); border-color: var(--silver); }
  .view:disabled { opacity: .4; cursor: default; }
  #viewer {
    flex: 1; min-height: 0; overflow: auto; margin: 0 18px 14px; padding: 10px 12px;
    border: 1px solid var(--edge); border-radius: 4px; background: var(--panel);
  }
  #viewer.raw {
    font: 12px/1.45 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere;
  }
  /* The conversation, set to be read: words in the text face at a width the
     eye can follow, what the tools did in small mono lines between them. */
  #viewer:not(.raw) { font: 15px/1.6 system-ui, sans-serif; padding: 0 24px 24px; }
  .turn { max-width: 860px; margin: 0 auto; border-bottom: 1px solid var(--edge); }
  .turn[open] { padding-bottom: 20px; }
  /* The head stays in view, so a long turn still says which one it is. */
  .turn_head {
    position: sticky; top: 0; z-index: 1; display: flex; align-items: baseline; gap: 10px;
    padding: 10px 0; background: var(--panel); color: var(--dim); font-size: 12px;
    cursor: pointer;
  }
  .turn_head:hover, .turn_head:hover .turn_gist { color: var(--silver); }
  .turn_name { flex: none; min-width: 48px; font-weight: 600; }
  .turn.latest .turn_name { color: var(--silver); }
  .turn_gist {
    flex: 1; min-width: 0; color: var(--ink); font-size: 14px;
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  /* An open turn shows its prompt in full; the head repeating it was noise. */
  .turn[open] > .turn_head .turn_gist { visibility: hidden; }
  .turn_meta { flex: none; margin-left: auto; }
  .turn_chev { font-size: 11px; }
  .turn:not([open]) .turn_chev::before { content: '\\25b8'; }

  .step { margin: 0 0 4px; }
  .said, .body { white-space: pre-wrap; overflow-wrap: anywhere; min-width: 0; }
  /* Who said it, over what they said. */
  .glyph { color: var(--dim); font-size: 11px; font-weight: 600; user-select: none; }
  .step.prompt, .step.reply, .step.media { margin: 14px 0; }
  .step.prompt > .glyph, .step.reply > .glyph { display: block; margin-bottom: 2px; }
  .step.prompt {
    padding: 10px 14px; border-radius: 6px; background: var(--head);
    border-left: 3px solid var(--silver);
  }
  .step.prompt .glyph { color: var(--silver); }
  .step.media .said { color: var(--dim); font-style: italic; }

  /* A sub agent's conversation, inside the one that started it. */
  .sub {
    --tint: color-mix(in srgb, var(--swapped) 7%, var(--panel));
    --band: color-mix(in srgb, var(--swapped) 18%, var(--panel));
    margin: 18px 0 22px 28px; border: 1px solid var(--swapped); border-left-width: 4px;
    border-radius: 8px; background: var(--tint); scroll-margin-top: 48px;
  }
  /* Stays in view under the turn's head, so a long one still says whose it is. */
  .sub > summary {
    position: sticky; top: 40px; display: flex; align-items: baseline; gap: 10px;
    padding: 7px 12px; border-radius: 6px; background: var(--band); font-size: 13px;
  }
  .sub_tag { flex: none; color: var(--swapped); font: 600 11px var(--mono); }
  .sub_name {
    min-width: 0; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .sub_model, .sub_time { flex: none; color: var(--dim); font-size: 11.5px; }
  .sub_time { margin-left: auto; }
  .sub_body { padding: 0 16px; font-size: 14px; }
  .sub_body::after {
    content: 'End of sub agent'; display: block; padding: 8px 0 10px;
    color: var(--swapped); font: 600 11px var(--mono);
  }
  .sub .turn_head { position: static; background: none; }
  .sub .step.prompt { background: var(--band); border-left-color: var(--swapped); }
  .sub .step.prompt > .glyph, .sub .step.reply > .glyph { color: var(--swapped); }
  .others > .glyph { display: block; margin: 14px 0 4px; }

  /* A reply's markdown. */
  .said.prose { white-space: normal; }
  .prose > * { margin: 0 0 10px; white-space: pre-wrap; }
  .prose > :last-child { margin-bottom: 0; }
  .prose h4 { margin-top: 18px; font-size: 16px; line-height: 1.35; color: var(--silver); }
  .prose > h4:first-child { margin-top: 0; }
  .prose .item { display: flex; gap: 8px; margin-bottom: 4px; }
  .prose .item + :not(.item) { margin-top: 12px; }
  .prose .item > :last-child { min-width: 0; }
  .prose > .glyph { margin: 12px 0 4px; }
  .prose .bullet { flex: none; min-width: 14px; color: var(--dim); }
  .prose blockquote { padding-left: 12px; border-left: 3px solid var(--edge); color: var(--quiet); }
  .prose code {
    padding: 1px 4px; border-radius: 3px; background: var(--soft); font: .88em var(--mono);
  }
  .prose pre {
    padding: 10px 12px; overflow-x: auto; white-space: pre; border-radius: 6px;
    background: var(--bg); font: 12.5px/1.5 var(--mono);
  }

  /* What happened between the words: one line each, opened for the rest. */
  summary { cursor: pointer; list-style: none; }
  summary::-webkit-details-marker { display: none; }
  details.step > summary {
    display: flex; align-items: baseline; gap: 8px; padding: 3px 8px; min-height: 26px;
    border-radius: 4px; font-size: 12.5px;
  }
  details.step > summary:hover, details.step[open] > summary { background: var(--soft); }
  details.step > summary::before {
    content: '\\25b8'; flex: none; width: 10px; color: var(--dim); font-size: 10px;
  }
  details.step[open] > summary::before { content: '\\25be'; }
  details.step > summary .glyph { flex: none; min-width: 48px; }
  .tool { flex: none; min-width: 48px; font: 600 12px var(--mono); color: var(--swapped); }
  .args, .gist { min-width: 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  /* Room for a mark's outline, which the cut at the edge would take off. */
  .args { flex: 0 1 auto; padding: 1px 2px; font: 12px var(--mono); color: var(--ink); }
  .gist { flex: 1 1 0; color: var(--dim); }
  .call > summary .gist { flex: 1 0 25%; text-align: right; font: 11.5px var(--mono); }
  details.step[open] > summary .args { white-space: pre-wrap; overflow-wrap: anywhere; }
  .call[open] > summary .gist { visibility: hidden; }
  .writing { margin: 10px 0; color: var(--dim); font-size: 12px; }
  .writing::after { content: '\\2026'; }
  /* What was held back is the point of its line, so it is said in full. */
  .held > summary { flex-wrap: wrap; }
  .held > summary .badge.held { display: none; }
  .held > summary .gist, .call.held > summary .gist {
    flex: 1 0 100%; padding-left: 18px; text-align: left; white-space: normal;
    color: var(--alert); visibility: visible;
  }
  .body {
    max-height: 420px; overflow: auto; margin: 4px 0 10px 18px; padding: 10px 12px;
    border-radius: 6px; background: var(--bg); font: 12px/1.5 var(--mono);
  }
  /* Chrome is not text anyone copies, and a drag across the page should not
     paint it. What is left selectable is what is worth copying: the
     conversation and the raw request, the figures, the kinds masked, and the
     alerts naming what was found. */
  header, #verdict, #notify, #session_title, #session_note, #side h2, #side h3,
  #side dt, .pick, .turn_head, summary, .glyph, .tool, .bullet, .badge, .key, .count,
  .flag {
    user-select: none;
    -webkit-user-select: none;
  }

  @media (prefers-reduced-motion: reduce) {
    mark.at, .flag.at, .step.at, .sub.at > summary, mark[data-type=leak].at { animation: none; }
  }
  @media (max-width: 960px) {
    .find { flex-wrap: wrap; }
    #viewer:not(.raw) { padding: 0 14px 14px; }
  }
  @media (max-width: 700px) {
    #bar { flex-wrap: wrap; gap: 8px 14px; padding: 8px 14px; }
    #verdict { padding-left: 14px; }
    main { display: flex; flex-direction: column; overflow-y: auto; }
    #side { flex: none; overflow: visible; border-right: 0; }
    #grip { display: none; }
    #sessions { max-height: 40vh; overflow-y: auto; }
    #center { flex: none; min-height: 80vh; }
  }
</style>
</head>
<body>
<header id="bar">
  <div class="brand">
    <h1><a href="${DASHBOARD_PATH}" title="Back to the newest session">Ithildin</a></h1>
    <span id="state">connecting</span>
  </div>
  <div id="verdict"><b>Connecting</b><span></span></div>
  <button id="notify" class="small" hidden>Alert me about leaks</button>
</header>
<main>
<aside id="side">
  <details class="section" id="fold_sessions" open>
    <summary><h2>Sessions<span class="chev"></span></h2></summary>
    <div id="sessions"></div>
  </details>
  <details class="section" id="fold_numbers">
    <summary><h2>Numbers<span class="chev"></span></h2></summary>
    <div id="numbers">
      <div class="group">
        <h3>Traffic</h3>
        <dl id="num_traffic"></dl>
      </div>
      <div class="group">
        <h3>Masking</h3>
        <div id="kinds"></div>
        <dl id="num_masking"></dl>
      </div>
      <div class="group">
        <h3>Safety</h3>
        <dl id="num_safety"></dl>
      </div>
      <div class="group">
        <h3>Shaping</h3>
        <dl id="num_shaping"></dl>
      </div>
      <div class="group">
        <h3>Cache</h3>
        <dl id="num_cache"></dl>
      </div>
    </div>
  </details>
</aside>
<div id="grip" role="separator" aria-orientation="vertical" aria-label="Resize the sessions"
  tabindex="0"></div>
<section id="center">
  <div id="session_head">
    <h3 id="session_title">Connecting</h3>
    <p id="session_note"></p>
    <div id="alerts"></div>
    <div id="agents" role="group" aria-label="Sub agents in this session" hidden></div>
  </div>
  <div id="find" class="find">
    <input id="detail_search" type="search"
      placeholder="Search this conversation"
      title="Enter: next match, Shift+Enter: previous"
      aria-label="Search this conversation">
    <span id="detail_count" class="count"></span>
    <div id="legend"></div>
    <span id="view_note" class="count"
      title="The conversation as it left this machine, after masking"></span>
    <button id="order" class="small"></button>
    <button id="view_chat" class="small view on" data-view="chat">Conversation</button>
    <button id="view_raw" class="small view" data-view="raw">Raw</button>
  </div>
  <div id="viewer"></div>
</section>
</main>
<script>
'use strict';
const POLL_MS = 1000;
// A reply being written is read this often, and only its own box drawn again.
const REPLY_MS = 250;
// A tab out of sight polls this many times slower: it still has leaks to
// notify of and its icon to turn, but nothing to draw each second.
const HIDDEN_POLLS = 5;
// A search in a body past this many characters waits for a pause in the
// typing: each rebuild lays the whole conversation out again.
const SEARCH_WAIT_CHARS = 200000;
const SEARCH_WAIT_MS = 150;
const FEED_MAX = 5000;
// The match the search last went to, among those marked.
let foundAt = 0;
const MARKS_MAX = 1000;
const ICON = ${JSON.stringify(FAVICON)};
const ICON_ALERT = ${JSON.stringify(FAVICON_ALERT)};
// What the proxy puts in place of what it holds back, to mark in a request.
const HELD_NOTICES = ${JSON.stringify(
  [IMAGE_NOTICE, INVENTORY_NOTICE, WITHHELD_NOTICE].map((notice) => notice.split(". ")[0]!),
)};
// Request bodies held in the page. Each can be megabytes, so the page keeps
// the few it may show again rather than every one it has read.
const TEXTS_MAX = 4;
// Requests without a session, and refusals, gather under this one.
const OTHER = '';
const feed = [];
// Each session the page has seen, in the order seen: its names, when it last
// sent, and what happened in it.
const sessions = new Map();
let chosen;
let since = 0;
let firstPoll = true;
let lastStats;
let lastWatch;
const texts = new Map();
// The shown request's text as JSON, and its fields outside the conversation
// as text, read once: megabytes to go through again on each rebuild.
let shownBody = { id: 0 };
// What each of those requests masked, from the proxy, by the same id.
const values = new Map();
// Each one's reply so far, and whether it is over.
const replies = new Map();
// The box in the conversation the shown request's reply is written in, with
// what it takes to draw it again; none in the raw view.
let liveBox;
// The thinking of earlier turns in each, from the replies the proxy kept.
const earlier = new Map();
// What the reader opened or closed, turns and folds alike, where it differs
// from how the page would set it: the view is rebuilt whenever a request
// arrives, and a rebuild must not undo a click.
const folds = new Map();
// Where the reader scrolled inside a long output, by the same keys, for the
// same reason.
const scrolls = new Map();
// The sessions in the order last laid out, kept while the pointer is on the
// list: sorted afresh each poll, a row moved out from under the click.
let sessionOrder = [];
// A rebuild held back while the reader has text selected in the conversation:
// it would drop the selection mid-copy. The next poll tries again.
let deferred = false;
// Whether the head lists every alert, or the newest alone.
let alertsOpen = false;
let shownId = 0;
// The request shown instead of the session's newest: the one a leak or a
// blocked call is in, until the reader picks a session or asks for the newest.
let pinned = 0;
// The session's sub agents by id, each a block in the conversation.
const subs = new Map();
// The ids it was last laid out with: another one means laying it out again.
let drawnSubs = '';
// What each was first asked, from the oldest request seen: compaction rewrites it.
const briefs = new Map();
// shownId when the sub agents are shown without a request of the session's own.
const BARE = -1;
// Goes before the keys of folds and scrolls inside a sub agent's block.
let keyPrefix = '';
// The shown request's own search matches and marks outside its messages, kept
// for when a block alone is drawn again.
let mainMatches = 0;
let beyond = [];
// What a call passes on to an agent it starts.
const CALL_KEYS = ['prompt', 'command', 'cmd', 'task', 'tasks'];
// A shorter brief has to be the whole argument: inside a command it says little.
const BRIEF_MIN = 12;
let view = 'chat';
// Which way the conversation runs: newest on top, or as it was said, oldest
// on top, which reads like a page. The reader's choice, kept between visits.
let oldestFirst = localStorage.getItem('ithildin.order') === 'oldest';
// Each session's shaping and cache figures, by the proxy's tally.
let tallies = {};
// The kind of mark the conversation is narrowed to, by its key in the legend.
let only;
// Stand-ins past MARKS_MAX in a text, counted by kind but not marked, so the
// legend tells the whole number.
let unmarked = {};

function byId(id) {
  return document.getElementById(id);
}

function byClass(tagName, className, text) {
  const node = document.createElement(tagName);
  node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function clock(ms) {
  return new Date(ms).toLocaleTimeString();
}

function plural(count, word) {
  return count + ' ' + word + (count === 1 ? '' : /(ch|s)$/.test(word) ? 'es' : 's');
}

// A size the reader can place: the largest unit that keeps it at least one, so a
// session's savings read as 11.2 GiB rather than 11503.5 MiB.
function bytes(chars) {
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let value = chars / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return value.toFixed(1) + ' ' + units[unit];
}

// A guard's notice runs long; the full text is in the card's tooltip.
function firstSentence(text) {
  return text.split(/(?<=[.!?])\\s/)[0];
}

function leakDetail(entry) {
  const outcome = entry.action === 'block' ? 'request refused' : 'request sent anyway';
  const what = entry.kind === 'known' ? 'A value the proxy always masks' : 'A watched string';
  // The preview is cut like any real value: its first and last characters.
  const shape = /^(.*) \\((\\d+)\\)$/.exec(entry.preview || '');
  const shown = shape ? ', ' + shape[1] + ' (' + plural(Number(shape[2]), 'character') + '),'
    : '';
  return what + shown + ' found unmasked at ' + entry.where + ' (' + outcome + ')';
}

// What happened, per session, from the events as they come.
function noteEntries(entries) {
  for (const entry of entries) {
    const id = entry.session || OTHER;
    let known = sessions.get(id);
    if (!known) {
      const name = entry.sessionName || (id === OTHER ? 'Other traffic' : id);
      known = { id, name, last: 0, masked: 0, swapped: 0, held: 0, leaked: 0 };
      sessions.set(id, known);
    }
    known.last = Math.max(known.last, entry.time);
    if (entry.type === 'masked') known.masked++;
    else if (entry.type === 'swapped') known.swapped++;
    else if (entry.type === 'blocked' || entry.type === 'refused') known.held++;
    else if (entry.type === 'leaked') known.leaked++;
  }
}

// The names the proxy has for each session: its agent's number, and the
// title the agent gave it, if any (titles.ts).
function noteNames(list) {
  for (const named of list || []) {
    const known = sessions.get(named.id);
    if (!known) continue;
    known.name = named.name;
    known.title = named.title;
  }
}

function sessionLabel(known) {
  return known.title || known.name;
}

// The sessions, newest first like the turns; other traffic last.
function renderSessions() {
  const list = [...sessions.values()]
    .sort((a, b) => (a.id === OTHER) - (b.id === OTHER) || b.last - a.last);
  if (byId('sessions').matches?.(':hover')) {
    const place = new Map(sessionOrder.map((id, i) => [id, i]));
    list.sort((a, b) => (place.get(a.id) ?? place.size) - (place.get(b.id) ?? place.size));
  }
  sessionOrder = list.map((known) => known.id);
  const rows = list.map((known) => {
    const button = byClass('button', 'pick session' + (known.id === chosen ? ' on' : ''));
    button.dataset.key = known.id;
    button.setAttribute('aria-pressed', String(known.id === chosen));
    const label = byClass('span', 'label');
    const title = byClass('span', 'title', sessionLabel(known));
    title.title = sessionLabel(known);
    label.append(title,
      byClass('small', '', (known.title ? known.name + ' \\u00b7 ' : '') + clock(known.last)));
    button.appendChild(label);
    if (known.leaked > 0) {
      const leaks = byClass('span', 'badge held', String(known.leaked));
      leaks.title = plural(known.leaked, 'leak') + '; click to go to the latest';
      leaks.addEventListener('click', (event) => {
        event.stopPropagation();
        goTo(feed.find((entry) => entry.type === 'leaked' &&
          (entry.session || OTHER) === known.id));
      });
      button.appendChild(leaks);
    }
    button.title = known.id === OTHER ? 'Requests without a session, and refusals'
      : 'Session ' + known.id;
    button.addEventListener('click', () => choose(known.id));
    return button;
  });
  replaceKept(byId('sessions'), rows);
  if (rows.length === 0) byId('sessions').appendChild(byClass('p', 'count', 'None yet'));
}

// A list of buttons drawn again, with the keyboard still on the one it was on.
function replaceKept(list, rows) {
  const held = document.activeElement;
  const key = held && held.parentElement === list ? held.dataset.key : undefined;
  list.replaceChildren(...rows);
  if (key !== undefined) rows.find((row) => row.dataset.key === key)?.focus();
}

// The sub agents' newest request each, of a conversation where there is one.
function newestOfEach(own) {
  const newest = new Map();
  for (const request of own) {
    const had = request.agent && newest.get(request.agent.id);
    if (request.agent && (!had || (!had.main && request.main)))
      newest.set(request.agent.id, request);
  }
  return newest;
}

// The order first seen, so none moves out from under a click.
const agentPlaces = new Map();
const byPlace = ([a], [b]) => agentPlaces.get(a) - agentPlaces.get(b);

// The blocks to lay out; none where a sub agent's own request is what is shown.
function noteSubs(own, sent) {
  for (const { agent } of own.slice().reverse()) {
    if (!agent) continue;
    if (!agentPlaces.has(agent.id)) agentPlaces.set(agent.id, agentPlaces.size);
    if (agent.brief && !briefs.has(agent.id)) briefs.set(agent.id, agent.brief);
  }
  const had = new Map(subs);
  subs.clear();
  if (sent && sent.agent) return;
  for (const [id, request] of [...newestOfEach(own)].sort(byPlace))
    subs.set(id, Object.assign(had.get(id) || { id }, { request }));
}

function subIds() {
  return [...subs.keys()].join(' ');
}

// A button per sub agent, to jump to its block.
function renderAgents(own) {
  const rows = [...newestOfEach(own)].sort(byPlace).map(([id, { agent, time }]) => {
    const button = byClass('button', 'small agent', agent.name);
    button.dataset.key = id;
    button.title = 'Sub agent: ' + agent.name + '\\nLast request ' + clock(time);
    button.addEventListener('click', () => showSub(id));
    return button;
  });
  byId('agents').hidden = rows.length === 0;
  replaceKept(byId('agents'), rows);
}

async function showSub(id) {
  view = 'chat';
  only = undefined;
  pinned = 0;
  shownId = 0;
  folds.set('sub ' + id, true);
  await showSession();
  reveal(subs.get(id)?.node, 'start');
}

// A place shown: what holds it opened, pulsing and in view.
function reveal(spot, block = 'center') {
  if (!spot) return;
  for (let open = spot.closest('details'); open; open = open.parentElement.closest('details'))
    open.open = true;
  spot.classList.remove('at');
  void spot.offsetWidth;
  spot.classList.add('at');
  spot.scrollIntoView({ block });
}

function squash(text) {
  return text.replace(/\\s+/g, ' ').trim();
}

// What a call hands to whatever it starts, also as it reads once the shell's
// quoting is off a command.
function callTexts(text) {
  const args = parsed(text);
  if (!args || typeof args !== 'object') return [];
  return CALL_KEYS.flatMap((key) => [args[key]].flat())
    .filter((value) => typeof value === 'string')
    .flatMap((value) => [squash(value),
      squash(value.replace(/'\\\\''/g, "'").replace(/\\\\(["$\`\\\\])/g, '$1'))]);
}

// Which call started which sub agent: one whose prompt or command holds what
// the agent was first asked, the whole argument before a part of one. Each
// call takes at most one.
function assign(calls, list) {
  const placed = new Map();
  const taken = new Set();
  const wanted = list.map((sub) => [sub, squash(briefs.get(sub.id) || '')])
    .filter(([, brief]) => brief)
    .sort((a, b) => b[1].length - a[1].length);
  for (const exact of [true, false])
    for (const [sub, brief] of wanted) {
      if (taken.has(sub) || (!exact && brief.length < BRIEF_MIN)) continue;
      const call = calls.find(([slot, texts]) => !placed.has(slot) &&
        texts.some((text) => (exact ? text === brief : text.includes(brief))));
      if (!call) continue;
      placed.set(call[0], sub);
      taken.add(sub);
    }
  return placed;
}

// Where the blocks go among a request's calls; the free ones may yet belong to
// a call in the reply being written.
function placement(items) {
  if (subs.size === 0) return undefined;
  const all = [...subs.values()];
  const at = assign(items.filter((item) => item.kind === 'tool_call')
    .map((item) => [item, callTexts(item.text)]), all);
  const taken = new Set(at.values());
  return { all, at, free: all.filter((sub) => !taken.has(sub)),
    others: byClass('div', 'others') };
}

// The reply's calls with their blocks; the rest go in the group of the others,
// so none is dropped.
function placeRest(place, parts) {
  const placed = assign(parts.filter((part) => part.kind === 'tool')
    .map((part) => [part, callTexts(part.text)]), place.free);
  const taken = new Set(placed.values());
  const left = place.free.filter((sub) => !taken.has(sub));
  place.others.replaceChildren(...(left.length === 0 ? []
    : [byClass('div', 'glyph', 'Other sub agents'), ...left.map((sub) => sub.node)]));
  return placed;
}

// A sub agent's block, shut until the reader opens it.
function subBlock(sub) {
  const box = byClass('details', 'sub');
  const head = document.createElement('summary');
  sub.model = byClass('span', 'sub_model');
  sub.time = byClass('span', 'sub_time');
  head.append(byClass('span', 'sub_tag', 'Sub agent'),
    byClass('span', 'sub_name', sub.request.agent.name), sub.model, sub.time);
  sub.inside = byClass('div', 'sub_body');
  box.append(head, sub.inside);
  sub.node = box;
  box.open = Boolean(folds.get('sub ' + sub.id));
  // A shut block's request is not held on to.
  if (!box.open) sub.data = undefined;
  fillSub(sub);
  box.addEventListener('toggle', () => toggleSub(sub, box));
  return box;
}

async function toggleSub(sub, box) {
  if (!box.open) {
    folds.delete('sub ' + sub.id);
    return;
  }
  folds.set('sub ' + sub.id, true);
  if (sub.node !== box || sub.filled === sub.request.id) return;
  await loadSub(sub);
  if (sub.node === box && box.open) drawSub(sub);
}

// An open block's newest request, kept with the block: the few texts the page
// holds would drop it, and each redraw would fetch it again.
async function loadSub(sub) {
  const id = sub.request.id;
  if (sub.data?.id === id) return;
  if (!(await load(id))) {
    sub.data = { id };
    return;
  }
  const text = texts.get(id);
  const masked = values.get(id) || [];
  const [found, reply] = await Promise.all([
    fetch('${REQUEST_PATH}?earlier&id=' + id, { cache: 'no-store' }),
    fetch('${REQUEST_PATH}?reply&id=' + id, { cache: 'no-store' }),
  ]);
  sub.data = { id, text, masked, body: parsed(text),
    earlier: found.ok ? await found.json() : [],
    reply: reply.ok ? await reply.json() : undefined };
}

async function loadOpenSubs() {
  for (const sub of subs.values()) if (folds.get('sub ' + sub.id)) await loadSub(sub);
}

// An open block's conversation, drawn as the session's own is.
function fillSub(sub) {
  const { data, request } = sub;
  sub.time.textContent = clock(request.time);
  sub.model.textContent = request.agent.model || data?.body?.model || '';
  sub.matches = 0;
  sub.unmarked = {};
  sub.live = undefined;
  sub.filled = sub.node.open && data ? data.id : undefined;
  if (!sub.filled) {
    sub.inside.replaceChildren();
    return;
  }
  const body = data.body;
  const items = body && typeof body === 'object'
    ? withReply(withEarlier(turns(body), data.earlier), data.reply) : [];
  if (items.length === 0) {
    sub.inside.replaceChildren(byClass('p', 'count', 'No conversation of it is kept.'));
    return;
  }
  const outer = [unmarked, liveBox, keyPrefix];
  unmarked = {};
  liveBox = undefined;
  keyPrefix = 'sub ' + sub.id + ' ';
  const marks = marksFor(chosen, data.masked);
  const { leaks, wants } = leaksFor(chosen, body);
  const all = { plain: marks.plain.concat(wants), model: marks.model.concat(wants) };
  const shown = conversation(items, all, byId('detail_search').value.trim(), leaks);
  const cut = request.cut ? [byClass('p', 'count', 'Cut at ' +
    '${BODY_BYTES_MAX / 1048576} MiB of ' + bytes(request.size))] : [];
  sub.inside.replaceChildren(...cut, ...shown.nodes);
  sub.matches = shown.matches;
  sub.unmarked = unmarked;
  sub.live = liveBox;
  [unmarked, liveBox, keyPrefix] = outer;
}

// One block drawn again, the conversation around it left as it was.
function drawSub(sub) {
  if (!sub.node) return;
  fillSub(sub);
  restoreScrolls(sub.node);
  showMatches();
}

function restoreScrolls(node) {
  for (const body of node.querySelectorAll('.body[data-key]'))
    if (scrolls.has(body.dataset.key)) body.scrollTop = scrolls.get(body.dataset.key);
}

function showMatches() {
  let matches = mainMatches;
  for (const sub of subs.values()) if (sub.node) matches += sub.matches;
  byId('detail_count').textContent = byId('detail_search').value.trim()
    ? plural(matches, 'match') : '';
  renderLegend(byId('viewer').classList.contains('raw'), beyond);
}

function selecting(node) {
  const selected = window.getSelection?.();
  return Boolean(selected && !selected.isCollapsed && node.contains?.(selected.anchorNode));
}

// Sub agents' new requests, drawn in their blocks alone.
async function followSubs(session) {
  for (const sub of subs.values()) {
    if (!sub.node) continue;
    sub.time.textContent = clock(sub.request.time);
    if (!sub.node.open || sub.filled === sub.request.id) continue;
    if (selecting(sub.node)) {
      deferred = true;
      continue;
    }
    await loadSub(sub);
    if (chosen !== session) return;
    drawSub(sub);
  }
}

// Nothing to search or mark: what the last conversation left there goes.
function noConversation() {
  subs.clear();
  drawnSubs = '';
  renderAgents([]);
  byId('find').hidden = true;
  byId('view_note').textContent = '';
  byId('detail_count').textContent = '';
  byId('legend').replaceChildren();
}

function choose(id, pin = 0, open) {
  subs.clear();
  drawnSubs = '';
  chosen = id;
  pinned = pin;
  shownId = 0;
  // Turn numbers count a session's own turns, so another session's folds
  // are not this one's.
  folds.clear();
  scrolls.clear();
  if (open) folds.set('sub ' + open, true);
  renderSessions();
  return showSession();
}

// A leak or a blocked call, wherever it is named, leads to where it is: the
// request holding it shown, its turn opened, the place marked, pulsing and in
// view. The newest request often does not hold it: a subagent's or a side
// request's leak, a call blocked before the history was cleared. So the kept
// requests are searched, the one it happened in first. Found in none, it ends
// at the session.
async function goTo(entry) {
  if (!entry) return;
  const id = entry.session || OTHER;
  view = 'chat';
  only = undefined;
  const found = await requestHolding(entry, id);
  if (id === chosen) {
    pinned = found.pin;
    shownId = 0;
    if (found.sub) folds.set('sub ' + found.sub, true);
    await showSession();
  } else {
    await choose(id, found.pin, found.sub);
  }
  const node = found.sub && subs.get(found.sub)?.node;
  reveal(node ? spotOf(node, entry) || node : spotOf(byId('viewer'), entry, true));
}

// The node to show for an entry: a leak's own mark, else its flag; a blocked
// call's card.
function spotOf(scope, entry, main) {
  if (entry.type === 'blocked')
    return entry.call ? spotIn(scope, '[data-call="' + entry.call + '"]', main) : null;
  return spotIn(scope, 'mark[data-leak="' + entry.id + '"]', main) ||
    spotIn(scope, '.flag[data-leak="' + entry.id + '"]', main);
}

// In the session's own conversation, a place there before a sub agent's copy
// of the same history.
function spotIn(scope, selector, main) {
  const first = scope.querySelector(selector);
  if (!main || subs.size === 0 || !first?.closest('.sub')) return first;
  return [...scope.querySelectorAll(selector)].find((node) => !node.closest('.sub')) || first;
}

// Where an entry's place can be shown: in a sub agent's block when its newest
// request holds it, else pinned on the kept request that does, if any.
async function requestHolding(entry, id) {
  if (id === OTHER) return { pin: 0 };
  const list = await (await fetch('${REQUESTS_PATH}', { cache: 'no-store' })).json();
  const own = (list.requests || []).filter((request) => request.session === id);
  const order = new Set([...own.filter((request) => request.turn === entry.turn),
    ...own.filter((request) => request.main && !request.agent),
    ...own.filter((request) => request.main), ...own]);
  for (const request of order) {
    if (!(await holds(entry, request.id))) continue;
    if (!request.agent) return { pin: request.id };
    const newest = newestOfEach(own).get(request.agent.id);
    if (newest.id === request.id || (await holds(entry, newest.id)))
      return { pin: 0, sub: request.agent.id };
    return { pin: request.id };
  }
  return { pin: 0 };
}

async function holds(entry, id) {
  if (!(await load(id))) return false;
  const body = parsed(texts.get(id));
  return Boolean(body && placeOf(entry, body));
}

function parsed(text) {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

// Where a leak or a blocked call is in a request body: the message it is in
// (-1 for the system prompt and tools), and for a leak the text that leaked,
// read out of the body by the place the proxy gave. Checked against the
// preview's first and last characters, so a later body that holds something
// else there is not taken for it. undefined: not in this body.
function placeOf(entry, body) {
  if (entry.type === 'blocked') {
    if (!entry.call) return undefined;
    const item = turns(body).find((each) => each.id === entry.call);
    return item && { at: item.at };
  }
  const value = valueAt(body, entry.where || '');
  if (typeof value !== 'string') return undefined;
  const at = /^(?:messages|input|contents)\\[(\\d+)\\]/.exec(entry.where);
  const place = at ? Number(at[1]) : -1;
  if (entry.start === undefined) return { at: place, text: '' };
  const text = value.slice(entry.start, entry.start + entry.length);
  const shape = /^(.*)\\u2026(.*) \\((\\d+)\\)$/.exec(entry.preview || '');
  const fits = text.length === entry.length && (!shape ||
    (text.toLowerCase().startsWith(shape[1].toLowerCase()) &&
      text.toLowerCase().endsWith(shape[2].toLowerCase())));
  return fits ? { at: place, text } : undefined;
}

// The value at a place like messages[3].content[0].text.
function valueAt(body, where) {
  let value = body;
  for (const [, index, key] of where.matchAll(/\\[(\\d+)\\]|([^.[\\]]+)/g)) {
    if (!value || typeof value !== 'object') return undefined;
    value = value[index !== undefined ? Number(index) : key];
  }
  return value;
}

// The picked session's name, what happened in it, and what went wrong.
function renderHead(known) {
  if (!known) {
    byId('session_title').textContent = 'No sessions yet';
    byId('session_note').textContent = '';
    byId('alerts').replaceChildren();
    return;
  }
  byId('session_title').textContent = sessionLabel(known);
  const note = byId('session_note');
  note.title = known.id === OTHER ? '' : 'Session ' + known.id;
  note.replaceChildren([
    known.title ? known.name : '',
    'last request ' + clock(known.last),
    plural(known.masked, 'value') + ' masked',
    known.swapped + ' swapped back',
    known.held ? known.held + ' held back' : '',
  ].filter(Boolean).join(' \\u00b7 '));
  if (known.leaked > 0)
    note.append(' \\u00b7 ', byClass('span', 'leaks', plural(known.leaked, 'leak')));
  const tally = tallyLine(tallies[known.id]);
  if (tally) note.append(byClass('br', ''), tally);
  const alarms = feed.filter((entry) => (entry.session || OTHER) === known.id &&
    (entry.type === 'leaked' || entry.type === 'blocked' || entry.type === 'refused'));
  // One line unless the reader asks for the rest: a list that grew with each
  // alert pushed the conversation down under the reader.
  const lines = alarms.slice(0, alertsOpen ? ALERTS_SHOWN : 1).map((entry) => {
    const line = byClass('div', 'alert');
    const what = entry.type === 'leaked' ? 'Leak' : entry.type === 'blocked' ? 'Blocked'
      : 'Refused ' + entry.status;
    const text = entry.type === 'leaked' ? leakDetail(entry) : entry.type === 'blocked'
      ? firstSentence(entry.text) : entry.text;
    line.append(byClass('span', 'when', clock(entry.time)), byClass('b', '', what), text);
    if (entry.text) line.title = entry.text;
    if (entry.type === 'leaked' || (entry.type === 'blocked' && entry.call)) {
      line.classList.add('go');
      line.setAttribute('role', 'button');
      line.tabIndex = 0;
      line.title = entry.type === 'leaked' ? 'Go to the message it was found in'
        : 'Go to the call it stopped';
      line.addEventListener('click', () => goTo(entry));
      line.addEventListener('keydown', (event) => {
        if (event.target !== line || (event.key !== 'Enter' && event.key !== ' ')) return;
        event.preventDefault();
        goTo(entry);
      });
    }
    return line;
  });
  if (alarms.length > 1) {
    const more = byClass('button', 'small more', alertsOpen ? 'fewer'
      : plural(alarms.length - 1, 'more alert'));
    more.addEventListener('click', (event) => {
      event.stopPropagation();
      alertsOpen = !alertsOpen;
      renderHead(known);
    });
    lines[0].append(more);
  }
  if (alertsOpen && alarms.length > ALERTS_SHOWN)
    lines.push(byClass('div', 'count', 'and ' + (alarms.length - ALERTS_SHOWN) + ' earlier'));
  byId('alerts').replaceChildren(...lines);
}
const ALERTS_SHOWN = 8;

// What shaping took off a session's requests and what its replies said the
// cache did, in a line; nothing for a session with neither.
function tallyLine(tally) {
  if (!tally) return '';
  const said = [];
  const shaped = tally.shapedMasked + tally.shapedCompacted + tally.shapedDeduped;
  if (shaped > 0) {
    const parts = [count(tally.shapedMasked) + ' stubbed'];
    if (tally.shapedCompacted) parts.push(count(tally.shapedCompacted) + ' compacted');
    if (tally.shapedDeduped) parts.push(count(tally.shapedDeduped) + ' repeats');
    said.push('Shaping: ' + parts.join(', ') + ', ' + bytes(tally.shapedSavedChars) + ' saved, ' +
      costSaved(tally));
  }
  const read = tally.usageCacheRead;
  const prompt = tally.usageInput + read + tally.usageCacheWrite;
  if (prompt > 0) {
    said.push('Cache: ' + Math.round((read / prompt) * 100) + '% read of ' + count(prompt) +
      ' prompt tokens, ' + breakCounts(tally, ' / ', ' breaks') + shapingWrote(tally, ', '));
  }
  return said.join(' \\u00b7 ');
}

// Traffic without a session has no conversation to show: a line per event.
function renderOther() {
  const viewer = byId('viewer');
  viewer.classList.add('raw');
  const lines = feed.filter((entry) => !entry.session).slice(0, 200).map((entry) => {
    const line = byClass('div', 'other_line');
    const text = entry.type === 'refused' ? 'Refused ' + entry.status + ': ' + entry.text
      : entry.type === 'request' ? 'Request ' + entry.route + (entry.endpoint || '') +
        ', scanned in ' + entry.ms + ' ms'
        : entry.type + ' ' + (entry.standIn || entry.where || entry.text || '');
    line.append(byClass('span', 'when', clock(entry.time)), text);
    return line;
  });
  viewer.replaceChildren(...lines);
}

function emptyNote() {
  const note = byClass('div', 'empty');
  note.append(byClass('b', '', 'No requests yet'),
    'Nothing yet. Send a prompt with a host, an email or a key.');
  return note;
}

// The picked session's conversation: its newest turn the proxy keeps, read
// again only when a newer one arrives.
async function showSession() {
  const known = sessions.get(chosen);
  renderHead(known);
  const viewer = byId('viewer');
  if (!known) {
    noConversation();
    viewer.classList.remove('raw');
    viewer.replaceChildren(emptyNote());
    return;
  }
  if (known.id === OTHER) {
    noConversation();
    renderOther();
    return;
  }
  const list = await (await fetch('${REQUESTS_PATH}', { cache: 'no-store' })).json();
  if (chosen !== known.id) return;
  if (!list.enabled) {
    noConversation();
    viewer.classList.add('raw');
    viewer.textContent = 'Off. Set ITHILDIN_KEEP_REQUESTS to a number above 0 to keep requests.';
    return;
  }
  const own = list.requests.filter((request) => request.session === known.id);
  const sent = (pinned && own.find((request) => request.id === pinned)) ||
    own.find((request) => request.main && !request.agent) ||
    own.find((request) => !request.agent);
  noteSubs(own, sent);
  if (!sent && subs.size === 0) {
    noConversation();
    viewer.classList.add('raw');
    viewer.textContent = 'No request of this session is kept any more.';
    return;
  }
  renderAgents(own);
  byId('find').hidden = false;
  const id = sent ? sent.id : BARE;
  if (id === shownId && drawnSubs === subIds()) return followSubs(known.id);
  const selected = window.getSelection?.();
  deferred = shownId !== 0 && Boolean(selected && !selected.isCollapsed &&
    viewer.contains(selected.anchorNode));
  if (deferred) return;
  if (sent && !(await load(sent.id))) return;
  if (chosen !== known.id) return;
  const first = shownId === 0;
  shownId = id;
  await loadOpenSubs();
  if (chosen !== known.id) return;
  noteSent(sent);
  showText(first ? 'top' : 'keep');
}

// When the shown request left, and the way back from one held on to.
function noteSent(sent) {
  const note = byId('view_note');
  note.textContent = !sent ? '' : 'As sent ' + clock(sent.time) +
    (sent.cut ? ', cut at ${BODY_BYTES_MAX / 1048576} MiB of ' + bytes(sent.size) : '');
  if (sent && sent.id === pinned) {
    // Held on the request a leak or block is in: newer turns do not move it.
    const newest = byClass('button', 'small more', 'show newest');
    newest.addEventListener('click', () => {
      pinned = 0;
      shownId = 0;
      showSession();
    });
    note.append(', where it was found ', newest);
  }
}

// A kept request's text and masked values, fetched once. false: not kept.
async function load(id) {
  if (texts.has(id)) return true;
  const [response, masked] = await Promise.all([
    fetch('${REQUEST_PATH}?id=' + id, { cache: 'no-store' }),
    fetch('${REQUEST_PATH}?masked&id=' + id, { cache: 'no-store' }),
  ]);
  if (!response.ok) return false;
  texts.set(id, await response.text());
  values.set(id, masked.ok ? await masked.json() : []);
  // The page may show an older turn again, so the last few are kept.
  // Never the shown one: a sub agent's requests would push it out.
  while (texts.size > TEXTS_MAX) {
    const oldest = [...texts.keys()].find((key) => key !== shownId);
    texts.delete(oldest);
    values.delete(oldest);
    replies.delete(oldest);
    earlier.delete(oldest);
  }
  return true;
}

// The answer first: did anything leak, and what is watched for one.
function renderVerdict(stats, watch) {
  const verdict = byId('verdict');
  const watched = watch.known + watch.terms;
  const detail = [];
  if (watch.known) detail.push(plural(watch.known, 'value') + ' the proxy always masks');
  if (watch.terms)
    detail.push(plural(watch.terms, 'listed string') + ' (' + watch.action + ')');
  let title;
  let note;
  let tip = detail.length ? 'Watching ' + detail.join(' and ') + '.' : '';
  if (stats.leaked > 0) {
    const last = feed.find((entry) => entry.type === 'leaked');
    verdict.className = 'bad';
    title = plural(stats.leaked, 'leak') + ' found';
    note = last ? 'Latest ' + clock(last.time) : '';
    if (last) tip = 'Latest in ' + last.where + '; click to go to it. ' + tip;
  } else if (watched > 0) {
    verdict.className = 'ok';
    title = 'No leaks';
    note = 'Watching ' + plural(watched, 'value');
  } else {
    verdict.className = 'unwatched';
    title = 'Nothing watched';
    note = 'Add a watch list to config.json';
  }
  verdict.title = tip;
  const clickable = stats.leaked > 0;
  verdict.classList.toggle('go', clickable);
  if (clickable) {
    verdict.setAttribute('role', 'button');
    verdict.tabIndex = 0;
  } else {
    verdict.removeAttribute?.('role');
    verdict.removeAttribute?.('tabindex');
  }
  verdict.replaceChildren(byClass('b', '', title), byClass('span', '', note));
}

// A row per figure, its label and value: read down a group, not across it.
function figures(id, rows) {
  byId(id).replaceChildren(...rows.flatMap(([label, value]) =>
    [byClass('dt', '', label), byClass('dd', '', String(value))]));
}

// A count with its thousands grouped, so "1,240" is not read as four figures.
// A figure the proxy did not send reads as 0 rather than blanking the page.
function count(value) {
  return (Number(value) || 0).toLocaleString();
}

// Shaping's estimated saving, in what the same tokens cost sent uncached:
// a read is a tenth of that, a step's rewrite up to twice (shape.ts). Below
// zero while a step has yet to pay for itself.
function tokensSaved(cost) {
  return 'about ' + count(Math.round(cost || 0)) + ' input tokens';
}

// The estimate, less what opencode's requests contributed: it sends every
// tool result it ever got, so the unshaped request it is measured against
// often could not have been sent.
function costSaved(shaped) {
  const unpruned = shaped.shapedSavedCostUnpruned || 0;
  const counted = (shaped.shapedSavedCost || 0) - unpruned;
  if (unpruned === 0) return tokensSaved(counted);
  if (counted === 0) return 'not estimated on opencode';
  return tokensSaved(counted) + ', opencode not counted';
}

// The traffic since the proxy started, per minute.
function perMinute(stats) {
  const minutes = (Date.now() - stats.startedAt) / 60000;
  return minutes < 0.1 ? '-' : (stats.requests / minutes).toFixed(1) + ' /min';
}

// Three groups, each answering one question: how busy is it, what did it change,
// and did anything get through. A figure with nothing in it says so rather than
// showing a zero that looks like a measurement.
function renderStats(stats, watch) {
  renderVerdict(stats, watch);
  const kinds = Object.entries(stats.kinds).sort((a, b) => b[1] - a[1]);
  const most = kinds.length ? kinds[0][1] : 1;
  byId('kinds').replaceChildren(...kinds.map(([kind, hits]) => {
    const row = byClass('div', 'kind');
    const bar = byClass('i', '');
    bar.style.width = Math.max(4, Math.round((hits / most) * 100)) + '%';
    row.append(byClass('span', '', kind), byClass('span', '', count(hits)), bar);
    return row;
  }));
  if (kinds.length === 0) byId('kinds').appendChild(byClass('p', 'count', 'None yet'));
  const average = stats.requests ? Math.round((stats.scanMsTotal || 0) / stats.requests) : 0;
  const swapped = stats.swappedText + stats.swappedCalls;
  const route = Object.entries(stats.routes).sort((a, b) => b[1] - a[1])[0];
  figures('num_traffic', [
    ['Scanned', count(stats.requests)],
    ['Rate', perMinute(stats)],
    ['Busiest', route ? route[0] + ' (' + count(route[1]) + ')' : 'none'],
    ['Scan time', average + ' ms avg, ' + stats.scanMsMax + ' max'],
  ]);
  figures('num_masking', [
    ['Values masked', count(stats.replacements)],
    ['Distinct', count(stats.distinct)],
    ['Swapped back', swapped === 0 ? '0' : count(swapped) +
      ' (' + stats.swappedText + ' text, ' + stats.swappedCalls + ' calls)'],
  ]);
  figures('num_safety', [
    ['Leaks found', stats.leaked ? String(stats.leaked) : 'none'],
    ['Held back', String(stats.blocked)],
    ['Refused', String(stats.refused)],
  ]);
  // Shaping off the wire, and what it cost per request. "none yet" rather than
  // a zero: a proxy that has not shaped anything is not the same as one whose
  // sessions have all opted out, and only the badge tells those apart.
  const saved = stats.shapedSavedChars || 0;
  figures('num_shaping', [
    ['Saved', saved === 0 ? 'none yet' : bytes(saved)],
    ['Cost saved', saved === 0 ? 'none yet' : costSaved(stats)],
    ['Per request', stats.requests ? bytes(Math.round(saved / stats.requests)) : 'none yet'],
    ['Stubbed', count(stats.shapedMasked || 0)],
    ['Compacted', count(stats.shapedCompacted || 0)],
    ['Repeats', count(stats.shapedDeduped || 0)],
  ]);
  renderCache(stats);
}

// What the replies said the prompts cost, and how often a conversation's
// cached prefix broke. The share read from the cache is the figure that says
// Prefix breaks by whose doing; redaction's only when there were any, as a
// value learned late is the rare case.
function breakCounts(counts, joiner, tail) {
  const agent = counts.cacheBreaksAgent || 0;
  const redaction = counts.cacheBreaksRedaction || 0;
  const shaping = counts.cacheBreaksShaping || 0;
  if (agent + redaction + shaping === 0) return tail ? 'no breaks' : 'none';
  const said = [agent + ' agent'];
  if (redaction) said.push(redaction + ' redaction');
  said.push(shaping + ' shaping');
  return said.join(joiner) + tail;
}

// What shaping's breaks wrote to the cache again, said only when they did.
function shapingWrote(counts, lead) {
  const wrote = counts.usageCacheWriteShaping || 0;
  return wrote ? lead + count(wrote) + ' tokens rewritten by shaping' : '';
}

// whether shaping's savings are real: a result already cached costs a tenth.
function renderCache(stats) {
  const read = stats.usageCacheRead || 0;
  const write = stats.usageCacheWrite || 0;
  const prompt = (stats.usageInput || 0) + read + write;
  figures('num_cache', [
    ['Read from cache', prompt ? Math.round((read / prompt) * 100) + '%' : 'no usage yet'],
    ['Prompt tokens', count(prompt) + ' (' + count(write) + ' written)'],
    ['Output tokens', count(stats.usageOutput || 0)],
    ['Prefix breaks', breakCounts(stats, ', ', '')],
    ['Shaping rewrote', count(stats.usageCacheWriteShaping || 0) + ' tokens'],
    ['Last break', stats.lastBreak || 'none'],
  ]);
}

function setState(text, className) {
  const state = byId('state');
  state.textContent = text;
  state.className = className;
}

// A leak shows in the tab: the count in the title and a red mark on the icon.
function alertTab(leaked) {
  document.title = (leaked > 0 ? '(' + leaked + ') ' : '') + 'Ithildin';
  byId('icon').href = leaked > 0 ? ICON_ALERT : ICON;
}

function offerNotifications() {
  const button = byId('notify');
  if (!('Notification' in window) || Notification.permission !== 'default') return;
  button.hidden = false;
  button.addEventListener('click', async function () {
    await Notification.requestPermission();
    button.hidden = true;
  });
}

// The places only, never the string: a notice can be seen over someone's shoulder.
function notifyLeaks(entries) {
  const leaks = entries.filter((entry) => entry.type === 'leaked');
  if (leaks.length === 0 || !('Notification' in window)) return;
  if (Notification.permission !== 'granted') return;
  const places = leaks.slice(0, 3).map((entry) => entry.where).join(', ');
  new Notification('Ithildin: ' + plural(leaks.length, 'leak') + ' found', { body: places });
}

// What is shown dims while the proxy does not answer: it is as of then.
function setStale(stale) {
  for (const id of ['viewer', 'sessions']) byId(id).classList.toggle('stale', stale);
}

// When the proxy last answered, and what it said then: a poll that brings
// nothing new draws nothing.
let heardAt = 0;
let drawn = '';
// Set by a proxy restart: everything shown is the old one's.
let redraw = false;
async function poll() {
  try {
    const response = await fetch('${ACTIVITY_PATH}?since=' + since, { cache: 'no-store' });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    const data = await response.json();
    setState('proxy up', 'up');
    heardAt = Date.now();
    setStale(false);
    if (data.next < since) {
      feed.length = 0;
      sessions.clear();
      texts.clear();
      replies.clear();
      earlier.clear();
      folds.clear();
      scrolls.clear();
      shownId = 0;
      pinned = 0;
      subs.clear();
      briefs.clear();
      drawnSubs = '';
      redraw = true;
      // The proxy restarted. What it noted before this poll was asked for from
      // the old one's place, so it is asked for again from the start.
      since = 0;
      if (data.next > 0) return;
    }
    since = data.next;
    feed.unshift(...data.entries.slice().reverse());
    feed.length = Math.min(feed.length, FEED_MAX);
    noteEntries(data.entries);
    noteNames(data.sessions);
    lastStats = data.stats;
    lastWatch = data.watch;
    tallies = data.tallies || {};
    const said = JSON.stringify([data.stats, data.watch, data.tallies, data.sessions]);
    const fresh = firstPoll || redraw || data.entries.length > 0 || said !== drawn;
    drawn = said;
    if (fresh) renderStats(data.stats, data.watch);
    alertTab(data.stats.leaked);
    // At first, the session that sent last; after that, the one picked.
    if (chosen === undefined || !sessions.has(chosen)) {
      const latest = [...sessions.values()].filter((known) => known.id !== OTHER)
        .sort((a, b) => b.last - a.last)[0];
      chosen = latest ? latest.id : sessions.has(OTHER) ? OTHER : undefined;
    }
    if (fresh) renderSessions();
    if (firstPoll || redraw || deferred ||
      data.entries.some((entry) => (entry.session || OTHER) === chosen))
      await showSession();
    redraw = false;
    await readReply();
    if (!firstPoll) notifyLeaks(data.entries);
    firstPoll = false;
  } catch (error) {
    setState('proxy not answering' + (heardAt ? ', shown as of ' + clock(heardAt) : ''), 'down');
    setStale(true);
  }
}

// The shown request's reply, read again until it is over. While it is written
// only its own box is drawn again: the conversation above it has not changed,
// and can be megabytes.
let reading = false;
async function readReply() {
  if (!shownId || reading) return;
  reading = true;
  try {
    if (shownId !== BARE) await readShown(shownId);
    for (const sub of [...subs.values()]) await readSubReply(sub);
  } finally {
    reading = false;
  }
}

async function readShown(id) {
  const known = replies.get(id);
  if (!earlier.has(id)) await readEarlier(id);
  if (known && known.done) return;
  const response = await fetch('${REQUEST_PATH}?reply&id=' + id, { cache: 'no-store' });
  // No longer kept: there is no more to come.
  const reply = response.ok ? await response.json() : { ...known, parts: known?.parts || [],
    done: true };
  const same = known && JSON.stringify(known) === JSON.stringify(reply);
  replies.set(id, reply);
  if (id !== shownId || same) return;
  if (reply.done || !liveBox) showText('keep');
  else drawLive(reply);
}

// The same for an open block's reply.
async function readSubReply(sub) {
  const data = sub.data;
  if (!sub.node?.open || !data?.text || data.reply?.done) return;
  const response = await fetch('${REQUEST_PATH}?reply&id=' + data.id, { cache: 'no-store' });
  const reply = response.ok ? await response.json()
    : { parts: data.reply?.parts || [], done: true };
  if (sub.data !== data || selecting(sub.node) ||
    JSON.stringify(reply) === JSON.stringify(data.reply)) return;
  data.reply = reply;
  if (reply.done || !sub.live) drawSub(sub);
  else drawLive(reply, sub.live);
}

// Earlier turns' thinking, read once: those replies are over by the time the
// request is sent.
async function readEarlier(id) {
  const response = await fetch('${REQUEST_PATH}?earlier&id=' + id, { cache: 'no-store' });
  if (!response.ok) return;
  const found = await response.json();
  earlier.set(id, found);
  if (id === shownId && found.length > 0) showText('keep');
}

// Earlier turns' thinking the agent did not send back, each before the rest
// of the turn it came with. A turn that already has its thinking keeps it,
// and one the request no longer holds gets none.
function withEarlier(items, found) {
  if (!found || found.length === 0) return items;
  const out = items.slice();
  for (const { at, text } of found) {
    if (out.some((item) => item.at === at && item.kind === 'thinking')) continue;
    const place = out.findIndex((item) => item.at >= at);
    if (place >= 0) out.splice(place, 0, { who: 'assistant', kind: 'thinking', text, at });
  }
  return out;
}

// The reply after the request's own conversation, as the turn the agent is on:
// the request itself holds only what came before.
function withReply(items, reply) {
  if (!reply || items.length === 0 || (reply.done && reply.parts.length === 0)) return items;
  // The tools offered carry no place; every other item does.
  const at = Math.max(-1, ...items.map((item) => item.at ?? -1)) + 1;
  return [...items, { who: 'assistant', kind: 'live', at, reply }];
}

// What the model has written so far, each part as the conversation shows it,
// the one being written open. Newest first or last, as the rest is.
function replySteps({ parts, done }, at, wants, needle, placed = new Map()) {
  let matches = 0;
  const nodes = parts.map((part, nth) => {
    const writing = !done && nth === parts.length - 1;
    let shown;
    if (part.kind === 'text')
      shown = said('reply', keyPrefix ? 'Sub agent' : 'Agent', part.text, wants, needle);
    else if (part.kind === 'thinking') {
      shown = fold('meta', writing ? 'Thinking \\u00b7 live' : thinkingHead(part.text), part.text,
        wants, needle, 'agent');
      if (writing) shown.node.open = true;
    } else {
      const gist = brief(part);
      const args = byClass('span', 'args');
      shown = fold('call', writing ? 'being written' : 'sent to the agent', part.text, wants,
        needle);
      matches += markInto(args, gist.text, wants, needle);
      shown.node.firstChild.prepend(byClass('span', 'tool', part.name || 'tool'), args);
    }
    matches += shown.matches;
    if (shown.fold) remember(shown.fold, at + ':' + nth);
    return placed.has(part) ? [shown.node, placed.get(part).node] : [shown.node];
  });
  if (!done)
    nodes.push([byClass('div', 'writing', parts.length ? 'Writing' : 'Waiting for the model')]);
  return { nodes: (oldestFirst ? nodes : nodes.reverse()).flat(), matches };
}

// Its first line, a reasoning summary's title most often: a bare "Thinking"
// between every call said nothing.
function thinkingHead(text) {
  const gist = oneLine(text.replace(/\\*\\*/g, '').split('\\n')[0], 100);
  return gist && !/^\\(hidden/.test(gist) ? 'Thinking \\u00b7 ' + gist : 'Thinking';
}

// The reply drawn again in its box. A selection in it is left alone until the
// reader lets go, and the scroll stays on what they were reading.
function drawLive(reply, live = liveBox) {
  const viewer = byId('viewer');
  const { box, at, wants, needle, prefix, place } = live;
  const selected = window.getSelection?.();
  if (selected && !selected.isCollapsed && box.contains(selected.anchorNode)) return;
  const top = viewer.scrollTop;
  const height = viewer.scrollHeight;
  const atEnd = height - top - viewer.clientHeight <= 24;
  const passed = top > 24 &&
    box.getBoundingClientRect().bottom <= viewer.getBoundingClientRect().top;
  // A long part scrolls in itself: at its end it follows, else it stays.
  const ends = new Map();
  for (const body of box.querySelectorAll('.body[data-key]'))
    ends.set(body.dataset.key, body.scrollHeight - body.scrollTop - body.clientHeight <= 24);
  const placed = place && placeRest(place, reply.parts);
  const outer = keyPrefix;
  keyPrefix = prefix;
  box.replaceChildren(...replySteps(reply, at, wants, needle, placed).nodes);
  keyPrefix = outer;
  for (const body of box.querySelectorAll('.body[data-key]')) {
    const key = body.dataset.key;
    // A block moved in here keeps its own places.
    const follows = key.startsWith(prefix + at + ':') && ends.get(key) !== false;
    body.scrollTop = follows ? body.scrollHeight : scrolls.get(key) || 0;
  }
  if (oldestFirst) viewer.scrollTop = atEnd ? viewer.scrollHeight : top;
  else viewer.scrollTop = passed ? top + viewer.scrollHeight - height : top;
}

// The request's conversation in order, as plain items to lay out: who said
// it, what kind of thing it is, and its text. Anthropic Messages, Chat
// Completions, Responses and Gemini, the formats the proxy forwards.
function turns(body) {
  const out = [];
  // Which message of the list an item came from, so the page can tell turns.
  let at = -1;
  const add = (who, kind, text, name, id) => {
    if (text !== '') out.push({ who, kind, text, name, at, ...(id ? { id } : {}) });
  };
  const asText = (value) => (typeof value === 'string' ? value : JSON.stringify(value, null, 1));
  const roleOf = (role) => (role === 'developer' ? 'system' : role === 'tool' ? 'tool' : role);
  const partText = (part) =>
    typeof part === 'string' ? part
      : part && typeof part.text === 'string' ? part.text
        : '[' + (part && part.type) + ']';
  const blocks = (who, content) => {
    if (typeof content === 'string') return add(who, who, content);
    if (!Array.isArray(content))
      return content == null ? undefined : add(who, 'other', asText(content));
    for (const block of content) {
      if (typeof block === 'string') {
        add(who, who, block);
        continue;
      }
      if (!block || typeof block !== 'object') continue;
      switch (block.type) {
        case 'text': case 'input_text': case 'output_text':
          add(who, who, String(block.text ?? ''));
          break;
        case 'thinking':
          add(who, 'thinking', String(block.thinking ?? ''));
          break;
        case 'redacted_thinking':
          add(who, 'thinking', '(hidden by the provider)');
          break;
        case 'tool_use': case 'server_tool_use':
          add(who, 'tool_call', asText(block.input ?? {}), block.name, block.id);
          break;
        case 'tool_result': {
          const result = block.content;
          const text = Array.isArray(result)
            ? result.map(partText).join('\\n')
            : asText(result ?? '');
          add(who, 'tool_result', text, undefined, block.tool_use_id);
          break;
        }
        case 'image': case 'document': case 'image_url': case 'input_image':
        case 'file': case 'input_file': case 'input_audio':
          add(who, 'media', '[' + block.type + ']');
          break;
        default:
          add(who, 'other', asText(block));
      }
    }
  };
  // Gemini mostly sends no id: pair by tool name and how many came before, as
  // gemini.ts does.
  const seen = new Map();
  const derived = (kind, name) => {
    const n = seen.get(kind + name) ?? 0;
    seen.set(kind + name, n + 1);
    return 'gemini:' + name + '#' + n;
  };
  // Gemini's parts carry no type: the key a part has says what it is.
  const parts = (who, content) => {
    if (typeof content === 'string') return add(who, who, content);
    if (!Array.isArray(content?.parts))
      return content == null ? undefined : add(who, 'other', asText(content));
    // A result's text goes by the kind the page knows for one.
    const said = who === 'tool' ? 'tool_result' : who;
    for (const part of content.parts) {
      if (!part || typeof part !== 'object') continue;
      const call = part.functionCall;
      const result = part.functionResponse;
      const media = part.inlineData || part.inline_data || part.fileData || part.file_data;
      if (typeof part.text === 'string')
        add(who, part.thought === true ? 'thinking' : said, part.text);
      else if (call)
        add('assistant', 'tool_call', asText(call.args ?? {}), call.name,
          call.id ?? derived('call ', call.name));
      else if (result)
        add('tool', 'tool_result', asText(result.response ?? {}), result.name,
          result.id ?? derived('result ', result.name));
      else if (media)
        add(who, 'media', '[' + (media.mimeType || media.mime_type || 'media') + ']');
      else if (part.executableCode)
        add('assistant', 'tool_call', String(part.executableCode.code ?? ''), 'code');
      else if (part.codeExecutionResult)
        add('tool', 'tool_result', String(part.codeExecutionResult.output ?? ''), 'code');
      else add(who, 'other', asText(part));
    }
  };
  if (body.system !== undefined) blocks('system', body.system);
  if (typeof body.instructions === 'string') add('system', 'system', body.instructions);
  const list = Array.isArray(body.messages) ? body.messages
    : typeof body.input === 'string' ? [{ role: 'user', content: body.input }]
      : Array.isArray(body.input) ? body.input : [];
  for (const item of list) {
    at++;
    if (!item || typeof item !== 'object') continue;
    if (item.type === 'function_call' || item.type === 'custom_tool_call')
      add('assistant', 'tool_call', asText(item.arguments ?? item.input ?? ''), item.name,
        item.call_id);
    else if (item.type === 'function_call_output' || item.type === 'custom_tool_call_output')
      add('tool', 'tool_result', asText(item.output ?? ''), undefined, item.call_id);
    else if (item.type === 'reasoning')
      add('assistant', 'thinking', (item.summary || []).map(partText).join('\\n') || '(hidden)');
    else if (item.role === 'tool')
      add('tool', 'tool_result', asText(item.content ?? ''), undefined, item.tool_call_id);
    else if (item.role) {
      blocks(roleOf(item.role), item.content);
      for (const call of item.tool_calls || [])
        add('assistant', 'tool_call', asText(call.function?.arguments ?? ''), call.function?.name,
          call.id);
    }
  }
  parts('system', body.systemInstruction ?? body.system_instruction);
  for (const turn of Array.isArray(body.contents) ? body.contents : []) {
    at++;
    if (!turn || typeof turn !== 'object') continue;
    const role = turn.role || 'user';
    parts(role === 'model' ? 'assistant' : role === 'function' ? 'tool' : role, turn);
  }
  // Gemini declares its functions in groups; a built-in tool is only a key.
  const tools = (Array.isArray(body.tools) ? body.tools : [])
    .flatMap((tool) => tool?.functionDeclarations || tool?.function_declarations || [tool]);
  if (tools.length > 0) {
    const names = tools.map((tool) =>
      tool?.name || tool?.function?.name || tool?.type || Object.keys(tool || {})[0]);
    out.unshift({ who: 'tools', kind: 'tools', text: names.join(', '), name: tools.length });
  }
  return out;
}

// The stand-ins to mark, found by how each starts: a search of the text for
// every one was a pass per value, which a long session's thousands of them
// made too slow to keep them all. Built once per set of marks.
const PREFIX_CHARS = 4;
const wantIndexes = new WeakMap();
function wantIndex(wants) {
  let index = wantIndexes.get(wants);
  if (index) return index;
  index = { byPrefix: new Map(), short: [] };
  const longest = wants.filter((want) => want.text).sort((a, b) => b.text.length - a.text.length);
  for (const want of longest) {
    if (want.text.length < PREFIX_CHARS) {
      index.short.push(want);
      continue;
    }
    const prefix = want.text.slice(0, PREFIX_CHARS);
    if (!index.byPrefix.has(prefix)) index.byPrefix.set(prefix, []);
    index.byPrefix.get(prefix).push(want);
  }
  wantIndexes.set(wants, index);
  return index;
}

// A stand-in is marked only where it stands whole, as the engine matches a
// value: a short one is inside plenty of words, and marking those reads as if
// the word had been masked.
const WORD_CHAR = /[\\p{L}\\p{N}_]/u;
function standsWhole(text, at, length) {
  const word = (char) => char !== undefined && WORD_CHAR.test(char);
  const end = at + length;
  return !(word(text[at - 1]) && word(text[at])) && !(word(text[end - 1]) && word(text[end]));
}

// Where the stand-ins are in a text: the earliest first, the longest of
// those starting at the same place, none inside another or inside a word.
function standInsIn(text, wants) {
  const index = wantIndex(wants);
  const found = [];
  const fits = (want, at) =>
    text.startsWith(want.text, at) && (want.loose || standsWhole(text, at, want.text.length));
  for (let at = 0; at < text.length; at++) {
    let hit = (index.byPrefix.get(text.slice(at, at + PREFIX_CHARS)) || [])
      .find((want) => fits(want, at));
    for (const want of index.short)
      if (fits(want, at) && want.text.length > (hit ? hit.text.length : 0)) hit = want;
    if (!hit) continue;
    const end = at + hit.text.length;
    found.push({ at, end, type: hit.type, title: hit.title, back: hit.back, leak: hit.leak });
    at = end - 1;
  }
  return found;
}

// The text in a node, with each stand-in of the card and each match of the
// search marked, as plain text nodes. Returns how many search matches. Pieces
// put stretches of the text in nodes of their own; what to mark is still found
// in the whole text, so the layout never hides a value.
function markInto(node, text, wants, needle, pieces = [{ node, from: 0, to: text.length }]) {
  const found = standInsIn(text, wants);
  let matches = 0;
  if (needle) {
    const lower = text.toLowerCase();
    const what = needle.toLowerCase();
    for (let at = lower.indexOf(what); at >= 0; at = lower.indexOf(what, at + what.length)) {
      matches++;
      if (matches <= MARKS_MAX) found.push({ at, end: at + what.length, type: 'found' });
    }
  }
  found.sort((a, b) => a.at - b.at || b.end - a.end);
  const drawn = [];
  let end = 0;
  for (const hit of found) {
    if (hit.at < end) continue;
    // Past the cap a mark is counted, not drawn: thousands of marks make the
    // page slow to lay out, and the reader wants the number, not each one.
    if (drawn.length >= MARKS_MAX) {
      unmarked[hit.type] = (unmarked[hit.type] || 0) + 1;
      if (hit.back) unmarked.back = (unmarked.back || 0) + 1;
      continue;
    }
    drawn.push(hit);
    end = hit.end;
  }
  let next = 0;
  for (const piece of pieces) {
    let from = piece.from;
    while (next < drawn.length && drawn[next].end <= from) next++;
    for (let i = next; i < drawn.length && drawn[i].at < piece.to; i++) {
      const hit = drawn[i];
      const at = Math.max(hit.at, from);
      piece.node.append(text.slice(from, at));
      from = Math.min(hit.end, piece.to);
      const mark = document.createElement('mark');
      mark.textContent = text.slice(at, from);
      mark.dataset.type = hit.type;
      if (hit.title) mark.title = hit.title;
      if (hit.back) mark.dataset.back = '';
      if (hit.leak) mark.dataset.leak = String(hit.leak);
      piece.node.appendChild(mark);
    }
    piece.node.append(text.slice(from, piece.to));
  }
  return matches;
}

// A reply's markdown as blocks: headings, lists, quotes, fenced code, tables
// left as typed, and in a line only bold and code. Each piece is a stretch of
// the text and the node it goes in; anything not understood stays as written.
const PROSE_MAX = 100000;
function prosePieces(root, text) {
  const pieces = [];
  const block = (tag, className) => root.appendChild(byClass(tag, className));
  const inline = (node, from, to) => {
    let last = from;
    for (const hit of text.slice(from, to).matchAll(/\`([^\`\\n]+)\`|\\*\\*([^*\\n]+)\\*\\*/g)) {
      const at = from + hit.index;
      const edge = hit[1] === undefined ? 2 : 1;
      if (at > last)
        pieces.push({ node: node.appendChild(byClass('span', '')), from: last, to: at });
      const inner = node.appendChild(byClass(edge === 2 ? 'b' : 'code', ''));
      pieces.push({ node: inner, from: at + edge, to: at + hit[0].length - edge });
      last = at + hit[0].length;
    }
    if (to > last) pieces.push({ node: node.appendChild(byClass('span', '')), from: last, to });
  };
  // Lines of one kind in a row, a paragraph's or a table's, are one block.
  let run;
  const close = () => {
    if (!run) return;
    if (run.tag === 'pre') pieces.push({ node: block('pre', ''), from: run.from, to: run.to });
    else inline(block(run.tag, ''), run.from, run.to);
    run = undefined;
  };
  let fence;
  let from = 0;
  for (const line of text.split('\\n')) {
    const to = from + line.length;
    const mark = /^\\s*(\`{3,}|~{3,})/.exec(line);
    if (fence) {
      if (mark && line.trim() === mark[1] && mark[1].startsWith(fence)) {
        close();
        fence = undefined;
      } else if (run) run.to = to;
      else run = { tag: 'pre', from, to };
    } else if (mark) {
      close();
      fence = mark[1];
      // What follows the fence is a language, or anything at all: shown.
      const info = line.indexOf(fence) + fence.length;
      if (line.slice(info).trim())
        pieces.push({ node: block('div', 'glyph'), from: from + info, to });
    } else {
      const head = /^#{1,6}\\s+/.exec(line);
      const item = /^(\\s*)([-*+]|\\d+[.)])\\s+/.exec(line);
      const quote = /^>\\s?/.exec(line);
      const tag = /^\\s*\\|/.test(line) ? 'pre' : 'p';
      if (head || item || quote || !line.trim()) close();
      if (head) inline(block('h4', ''), from + head[0].length, to);
      else if (quote) inline(block('blockquote', ''), from + quote[0].length, to);
      else if (item) {
        const row = block('div', 'item');
        row.style.marginLeft = Math.min(item[1].length, 12) * 8 + 'px';
        row.append(byClass('span', 'bullet', /\\d/.test(item[2]) ? item[2] : '\\u2022'));
        inline(row.appendChild(byClass('div', '')), from + item[0].length, to);
      } else if (line.trim()) {
        if (run && run.tag !== tag) close();
        if (run) run.to = to;
        else run = { tag, from, to };
      }
    }
    from = to + 1;
  }
  close();
  return pieces;
}

// Harness text in a user turn (reminders, command output): folded, not shown
// as something the user typed.
const WRAPPED = /^\\s*<([a-z][\\w-]*)[\\s>]/;
// What a tool call is about, in a few words: its command, file or pattern.
const BRIEF_KEYS = ['command', 'cmd', 'file_path', 'path', 'pattern', 'url', 'query',
  'description', 'prompt'];

function oneLine(text, max) {
  const line = text.replace(/\\s+/g, ' ').trim();
  return line.length > max ? line.slice(0, max) + '\\u2026' : line;
}

// The call's gist, and whether its input holds more than that.
function brief(item) {
  let args;
  try {
    args = JSON.parse(item.text);
  } catch {
    args = undefined;
  }
  if (args && typeof args === 'object' && !Array.isArray(args)) {
    const key = BRIEF_KEYS.find((name) => typeof args[name] === 'string');
    if (key) return { text: oneLine(args[key], 100), more: Object.keys(args).length > 1 };
  }
  return { text: oneLine(item.text, 100), more: item.text.length > 100 };
}

// A folded block: one dim line, opened when something in it is marked.
function fold(className, head, text, wants, needle, label) {
  const box = byClass('details', 'step ' + className);
  const summary = document.createElement('summary');
  if (label !== undefined) summary.appendChild(byClass('span', 'glyph', label));
  summary.appendChild(byClass('span', 'gist', head));
  const body = byClass('div', 'body');
  const matches = markInto(body, text, wants, needle);
  box.append(summary, body);
  // Folded, it still says what it holds; it opens for this card's values,
  // what was held back, and the search.
  for (const [type, selector] of MARK_KINDS) {
    const count = body.querySelectorAll(selector).length;
    if (count > 0) summary.appendChild(byClass('span', 'badge ' + type, String(count)));
  }
  // Text that is only the proxy's notice of what it held back, a blocked
  // call's result most often, says so in its head, red, and stays shut:
  // opened, it said the same thing again under it.
  const held = body.querySelector('mark[data-type=held]');
  const notice = held !== null && text.trimStart().startsWith(held.textContent) &&
    body.querySelector('mark:not([data-type=masked]):not([data-type=held])') === null;
  if (notice) box.classList.add('held');
  box.open = !notice && body.querySelector('mark:not([data-type=masked])') !== null;
  return { node: box, matches, fold: box };
}

// A fold as the reader last left it, unless the search has a match inside:
// that opens it. Only a choice that differs from the page's own is kept, so
// a turn the reader never touched closes once a newer one arrives.
function remember(box, name) {
  const key = keyPrefix + name;
  const body = box.querySelector(':scope > .body');
  if (body) {
    body.dataset.key = key;
    body.addEventListener('scroll', () => scrolls.set(key, body.scrollTop));
  }
  const usual = box.open;
  const found = box.querySelector('mark[data-type=found]') !== null;
  if (folds.has(key) && !found) box.open = folds.get(key);
  box.addEventListener('toggle', () => {
    if (box.open === usual) folds.delete(key);
    else folds.set(key, box.open);
  });
}

// Who a block the harness wrapped in a tag came from: what the reader ran
// with "!" or a slash command is theirs, its output the shell's, and the
// rest (reminders, notices) the harness's own.
function speaker(tag) {
  if (/^(bash-input|command-)/.test(tag)) return 'you';
  if (/(stdout|stderr)$/.test(tag)) return 'shell';
  return 'harness';
}

// A wrapped block's head: its tag, then the first line inside it.
function wrapped(tag, text) {
  const inner = text.replace(/<\\/?[a-z][\\w-]*[^>]*>/g, ' ').trim();
  return inner ? tag + '  ' + oneLine(inner, 100) : tag;
}

function said(className, glyph, text, wants, needle) {
  const box = byClass('div', 'step ' + className);
  const words = byClass('div', 'said');
  const prose = className === 'reply' && text.length <= PROSE_MAX;
  if (prose) words.classList.add('prose');
  const matches = markInto(words, text, wants, needle,
    prose ? prosePieces(words, text) : undefined);
  box.append(byClass('span', 'glyph', glyph), words);
  return { node: box, matches };
}

// The conversation, newest first or as it was said, turns and the messages in
// them alike: what you and the agent said set as text, and a line for each
// call, its result folded in it, and for the system prompt, the tools and
// harness text. Only the newest turn is open; a closed turn's head
// says what was asked and how many calls it took, so the closed ones still
// read. The model's own words get
// the marks that say which stand-ins came back to it real; a leak is flagged
// on the message it was found in.
function conversation(items, marks, needle, leaks, place) {
  const results = new Map();
  for (const item of items)
    if (item.kind === 'tool_result' && item.id) results.set(item.id, item);
  const paired = new Set();
  const flagged = new Set();
  // A turn starts at each message holding something the user typed, not a
  // reminder or a tool result beside one. Each turn hangs on a rail.
  // Its title is what was typed there: the message's first item is often the
  // tool result or reminder the harness put beside it.
  const prompts = new Map();
  for (const item of items)
    if (item.kind === 'user' && !WRAPPED.test(item.text) && !prompts.has(item.at))
      prompts.set(item.at, item.text);
  // A note the harness repeats between steps, a token count after every
  // result, shows once a turn: one each time buried the steps between them.
  // Known by its text with the figures taken out.
  let notes = new Set();
  const nodes = [];
  const calls = [];
  const repeats = [];
  const metas = [];
  // What each turn holds, kept apart until the end so it can go in newest
  // first; a leak's flag stays above the message it is about.
  const groups = [];
  let turn;
  let count = 0;
  let started = -2;
  // Folds are known by where their message sits, which a later request of the
  // same conversation leaves alone, so a rebuild finds the reader's choices.
  const seen = new Map();
  const start = (title, asked) => {
    turn = document.createElement('details');
    turn.className = 'turn';
    const head = byClass('summary', 'turn_head');
    head.appendChild(byClass('span', 'turn_name', title));
    if (asked) head.appendChild(byClass('span', 'turn_gist', oneLine(asked, 120)));
    const meta = byClass('span', 'turn_meta');
    head.append(meta, byClass('span', 'chev turn_chev'));
    metas.push(meta);
    turn.appendChild(head);
    nodes.push(turn);
    groups.push([]);
    calls.push(0);
    repeats.push(0);
  };
  let matches = 0;
  // also: the messages of a result shown under its call, whose leaks are
  // flagged on the call's card.
  const put = (item, shown, also = []) => {
    if (!turn) start('Before the first prompt');
    const group = [];
    for (const at of [item.at, ...also]) {
      const found = leaks.get(at);
      if (!found || flagged.has(at)) continue;
      flagged.add(at);
      for (const { entry, text } of found) {
        const what = text ? '\\u201c' + oneLine(text, 80) + '\\u201d \\u00b7 ' : '';
        const flag = byClass('div', 'flag', '\\u26a0 Leak: ' + what + leakDetail(entry));
        flag.dataset.at = String(at);
        flag.dataset.leak = String(entry.id);
        group.push(flag);
      }
    }
    if (item.id) shown.node.dataset.call = item.id;
    group.push(shown.node);
    groups[groups.length - 1].push(group);
    matches += shown.matches;
    const nth = seen.get(item.at) || 0;
    seen.set(item.at, nth + 1);
    if (shown.fold) remember(shown.fold, item.at + ':' + nth);
  };
  const plain = marks.plain;
  const model = marks.model;
  for (const sub of place?.all || []) subBlock(sub);
  let rest = false;
  for (const item of items) {
    if (prompts.has(item.at) && item.at !== started) {
      started = item.at;
      start('Turn ' + ++count, prompts.get(item.at));
      notes = new Set();
    }
    if (item.kind === 'tools') {
      put(item, fold('meta', item.name + ' tools offered', item.text, plain, needle, 'system'));
    } else if (item.kind === 'system') {
      const note = item.at >= 0;
      const shape = item.text.replace(/\\d+/g, '#');
      if (note && notes.has(shape)) {
        repeats[repeats.length - 1]++;
        continue;
      }
      if (note) notes.add(shape);
      const size = item.text.length + ' characters';
      const head = (note ? 'System note' : 'System prompt') + ' \\u00b7 ' + size;
      put(item, fold('meta', head, item.text, plain, needle, 'system'));
    } else if (item.kind === 'user') {
      const tag = WRAPPED.exec(item.text);
      if (tag) put(item, fold('meta', wrapped(tag[1], item.text), item.text, plain, needle,
        speaker(tag[1])));
      else
        put(item, said('prompt', keyPrefix ? 'Main chat asked' : 'You', item.text, plain, needle));
    } else if (item.kind === 'assistant') {
      put(item, said('reply', keyPrefix ? 'Sub agent' : 'Agent', item.text, model, needle));
    } else if (item.kind === 'thinking') {
      put(item, fold('meta', thinkingHead(item.text), item.text, plain, needle, 'agent'));
    } else if (item.kind === 'live') {
      const box = byClass('div', 'live');
      const placed = place && placeRest(place, item.reply.parts);
      rest = true;
      const steps = replySteps(item.reply, item.at, model, needle, placed);
      box.append(...steps.nodes);
      liveBox = { box, at: item.at, wants: model, needle, prefix: keyPrefix, place };
      put(item, { node: box, matches: steps.matches });
    } else if (item.kind === 'tool_call') {
      const result = item.id ? results.get(item.id) : undefined;
      if (result) paired.add(result);
      const gist = brief(item);
      const args = byClass('span', 'args');
      matches += markInto(args, gist.text, model, needle);
      const output = result ? result.text : '';
      const lines = output.trimEnd().split('\\n');
      const first = output ? oneLine(lines[0], 90) : 'no output';
      const body = (gist.more ? item.text + '\\n\\n' : '') + output;
      const shown = fold('call', lines.length > 1 ? lines.length + ' lines' : first, body, plain,
        needle);
      // A refusal says what it was, not how long.
      if (shown.node.classList.contains('held'))
        shown.node.querySelector('.gist').textContent = oneLine(output, 300);
      shown.node.firstChild.prepend(byClass('span', 'tool', item.name || 'tool'), args);
      put(item, shown, result ? [result.at] : []);
      const agent = place?.at.get(item);
      if (agent) groups[groups.length - 1].at(-1).push(agent.node);
      calls[calls.length - 1]++;
    } else if (item.kind === 'tool_result') {
      if (paired.has(item)) continue;
      put(item, fold('out', oneLine(item.text, 90), item.text, plain, needle, 'result'));
    } else if (item.kind === 'media') {
      put(item, said('media', '', item.text, plain, needle));
    } else {
      put(item, fold('meta', item.kind, item.text, plain, needle, item.who));
    }
  }
  if (place && !rest) placeRest(place, []);
  // Nothing of the session's own to hang them on: the group stands alone.
  if (place && nodes.length === 0) return { nodes: [place.others], matches };
  nodes.forEach((node, index) => {
    if (!oldestFirst) groups[index].reverse();
    for (const group of groups[index]) node.append(...group);
    const latest = index === nodes.length - 1;
    if (place && latest) node.append(place.others);
    const said = [];
    if (calls[index] > 0) said.push(plural(calls[index], 'tool call'));
    if (repeats[index] > 0) said.push(plural(repeats[index], 'repeated note') + ' hidden');
    if (latest && count > 0) said.push('latest');
    metas[index].textContent = said.join(' \\u00b7 ');
    if (latest && count > 0) node.classList.add('latest');
    // An older turn opens when the search found something in it.
    node.open = latest || node.querySelector('mark[data-type=found]') !== null;
    remember(node, 'turn ' + (index + 1));
  });
  return { nodes: oldestFirst ? nodes : nodes.reverse(), matches };
}

// The left column's width, which the reader sets by dragging the handle or
// with the arrow keys on it, kept between visits. It stays wide enough for a
// session's name and narrow enough to leave the conversation room.
const SIDE_MIN = 180;
const SIDE_MAX = 560;
function resizable(grip) {
  const main = grip.parentElement;
  const set = (width) => {
    const px = Math.round(Math.min(SIDE_MAX, Math.max(SIDE_MIN, width)));
    main.style.setProperty('--side', px + 'px');
    grip.setAttribute('aria-valuenow', String(px));
    return px;
  };
  let width = set(Number(localStorage.getItem('ithildin.side')) || 290);
  const keep = () => localStorage.setItem('ithildin.side', String(width));
  grip.addEventListener('pointerdown', (event) => {
    event.preventDefault();
    grip.setPointerCapture(event.pointerId);
    grip.classList.add('on');
    const left = main.getBoundingClientRect().left;
    const move = (moved) => (width = set(moved.clientX - left));
    const done = () => {
      grip.classList.remove('on');
      grip.removeEventListener('pointermove', move);
      grip.removeEventListener('pointerup', done);
      keep();
    };
    grip.addEventListener('pointermove', move);
    grip.addEventListener('pointerup', done);
  });
  grip.addEventListener('keydown', (event) => {
    const step = event.key === 'ArrowLeft' ? -20 : event.key === 'ArrowRight' ? 20 : 0;
    if (step === 0) return;
    event.preventDefault();
    width = set(width + step);
    keep();
  });
  grip.addEventListener('dblclick', () => {
    width = set(290);
    keep();
  });
}

// What to mark in a session's conversation: the stand-ins the proxy made,
// and what it held back (a guard's refusal, a withheld file or image). In
// the model's own words, a stand-in it used that came back real is marked so.
function marksFor(id, masked = []) {
  const back = new Map();
  const known = new Map();
  // The request's own values first: every one it masked, however many, where
  // the feed has only the newest across all sessions.
  for (const value of masked) if (!known.has(value.standIn)) known.set(value.standIn, value);
  // The session's own first, so a value of its own is never crowded out.
  const own = (entry) => (entry.session || OTHER) === id;
  for (const entry of feed.filter(own).concat(feed.filter((entry) => !own(entry)))) {
    if (!entry.standIn) continue;
    if (entry.type === 'swapped' && own(entry)) {
      if (!back.has(entry.standIn)) back.set(entry.standIn, new Set());
      back.get(entry.standIn).add(entry.where === 'reply text' ? 'the reply' : entry.where);
    }
    if (!known.has(entry.standIn)) known.set(entry.standIn, entry);
  }
  const held = new Map(HELD_NOTICES.map((text) => [text, 'The proxy held this back']));
  for (const entry of feed)
    if (entry.type === 'blocked') held.set(firstSentence(entry.text), entry.text);
  const heldMarks = [...held].map(([text, title]) => ({ text, type: 'held', title }));
  // A home directory's stand-in is its path with the user swapped, so only the
  // user is marked: the rest is the real path, never masked.
  const value = ([text, entry]) => ({
    text: entry.kind === 'home' ? text.slice(text.search(/[^\\\\/]*$/)) : text,
    type: 'masked', title: valueTitle(entry),
  });
  const plain = [...known].map(value);
  const model = [...known].map(([text, entry]) => !back.has(text) ? value([text, entry]) : {
    ...value([text, entry]), back: true,
    title: valueTitle(entry) + '\\nThe model used it, and the proxy put the real value back in ' +
      [...back.get(text)].join(', ') + '.',
  });
  return { plain: plain.concat(heldMarks), model: model.concat(heldMarks) };
}

// Each leak of a session this body holds, by the message it is in, with the
// text that leaked; and that text as marks, red wherever it stands.
function leaksFor(id, body) {
  const leaks = new Map();
  const wants = [];
  for (const entry of feed) {
    if (entry.type !== 'leaked' || (entry.session || OTHER) !== id) continue;
    const place = body && placeOf(entry, body);
    if (!place) continue;
    if (!leaks.has(place.at)) leaks.set(place.at, []);
    leaks.get(place.at).push({ entry, text: place.text });
    if (place.text)
      wants.push({ text: place.text, type: 'leak', loose: true, leak: entry.id,
        title: 'Leaked: ' + leakDetail(entry) });
  }
  return { leaks, wants };
}

// What a stand-in stands for: the kind of value, the rule that matched it,
// and the preview of the real value.
function valueTitle(entry) {
  const shape = /^(.*) \\((\\d+)\\)$/.exec(entry.preview || '');
  const real = shape ? shape[1] + ', ' + plural(Number(shape[2]), 'character') : entry.preview;
  return (VALUE_KINDS[entry.kind] || entry.kind) + ', masked' +
    '\\nThe model sees this stand-in; the real value stays on this machine.' +
    (real ? '\\nReal value: ' + real : '') +
    (entry.rule ? '\\nFound by rule ' + entry.rule : '');
}

// The kinds a stand-in can be (aliasKind, and kindOf's secret), in words.
const VALUE_KINDS = {
  email: 'Email address',
  host: 'Host name',
  'user-at-host': 'User at host',
  user: 'User name',
  home: 'Home directory',
  ipv4: 'IP address',
  ipv6: 'IPv6 address',
  mac: 'MAC address',
  label: 'Personal detail',
  secret: 'Secret',
};

// The kinds of mark as the page shows them, for the key and the folds.
const MARK_KINDS = [
  ['masked', 'mark[data-type=masked]', 'masked'],
  ['back', 'mark[data-back]', 'swapped back'],
  ['held', 'mark[data-type=held]', 'held back'],
  ['leak', 'mark[data-type=leak]', 'leaked'],
];

// A key to the marks, with counts. In the conversation a click narrows it to
// the messages holding that kind and a second click shows all again; in the
// raw text, which has no messages, it goes to the next of that kind.
function renderLegend(raw, beyond = []) {
  const viewer = byId('viewer');
  if (raw || !MARK_KINDS.some(([type, selector]) =>
    type === only && viewer.querySelector(selector))) only = undefined;
  const keys = MARK_KINDS.flatMap(([type, selector, words]) => {
    const marks = [...viewer.querySelectorAll(selector)];
    if (marks.length === 0) return [];
    const key = byClass('button', 'key ' + type + (type === only ? ' on' : ''));
    let over = unmarked[type] || 0;
    for (const sub of subs.values()) if (sub.node) over += sub.unmarked[type] || 0;
    key.append(byClass('mark', '', String(marks.length + over)), ' ' + words +
      (over ? ' (first ' + marks.length + ' marked)' : ''));
    key.dataset.type = type;
    key.title = raw ? 'Go to the next' : 'Show only the messages with these';
    let next = 0;
    key.addEventListener('click', () => {
      if (!raw) {
        only = only === type ? undefined : type;
        for (const other of byId('legend').children)
          other.classList.toggle('on', other.dataset.type === only);
        narrow(viewer);
        viewer.scrollTop = 0;
        return;
      }
      const mark = marks[next++ % marks.length];
      for (const at of viewer.querySelectorAll('mark.at')) at.classList.remove('at');
      void mark.offsetWidth;
      for (let open = mark.closest('details'); open; open = open.parentElement.closest('details'))
        open.open = true;
      mark.classList.add('at');
      mark.scrollIntoView({ block: 'center' });
    });
    return [key];
  });
  const notes = beyond.map(({ count, field }) =>
    byClass('span', 'count', '+' + count + ' in ' + field + ', outside the messages'));
  byId('legend').replaceChildren(...keys, ...notes);
  narrow(viewer);
}

// Stand-ins in the parts of a request the conversation does not show, such as
// the metadata an agent sends for the provider's own checks: the raw view
// marks them, so without a note its count and the conversation's disagree.
const SHOWN_FIELDS = ['system', 'instructions', 'messages', 'input',
  'systemInstruction', 'system_instruction', 'contents'];

// \`rest\` keeps each field's text between calls on one body.
function outside(body, wants, rest = {}) {
  if (!body || typeof body !== 'object') return [];
  return Object.keys(body).flatMap((field) => {
    if (SHOWN_FIELDS.includes(field)) return [];
    rest[field] ??= JSON.stringify(body[field]) || '';
    const count = standInsIn(rest[field], wants).length;
    return count ? [{ count, field }] : [];
  });
}

// The conversation narrowed to the legend's kind: a message without one is
// hidden, and a turn without one too. Folds stay as the reader left them, so
// clearing the filter puts back what was there before.
function narrow(viewer) {
  const kind = MARK_KINDS.find(([type]) => type === only);
  for (const turn of viewer.querySelectorAll('details.turn')) {
    let any = false;
    for (const child of [...turn.children].slice(1)) {
      const keep = !kind || child.querySelector(kind[1]) !== null;
      child.hidden = !keep;
      any = any || keep;
    }
    turn.hidden = !any;
  }
}

// The kept text laid out, at the top for a session just picked, where the
// reader was when a newer turn arrives, at the first match for a search.
function showText(place) {
  const alone = shownId === BARE;
  const text = alone ? '' : texts.get(shownId);
  if (text === undefined) return;
  const viewer = byId('viewer');
  const needle = byId('detail_search').value.trim();
  const marks = marksFor(chosen, values.get(shownId) || []);
  if (shownBody.id !== shownId || shownBody.text !== text) {
    shownBody = { id: shownId, text, body: undefined, rest: {} };
    try {
      shownBody.body = JSON.parse(text);
    } catch {
      // Not JSON: shown raw.
    }
  }
  const body = shownBody.body;
  const items = body && typeof body === 'object'
    ? withReply(withEarlier(turns(body), earlier.get(shownId)), replies.get(shownId)) : [];
  const raw = !alone && (view === 'raw' || items.length === 0);
  byId('view_chat').disabled = !alone && items.length === 0;
  byId('view_raw').disabled = alone;
  for (const button of document.querySelectorAll('.view'))
    button.classList.toggle('on', button.dataset.view === (raw ? 'raw' : 'chat'));
  // The newest is on top, so a reader there sees it arrive, and one who
  // scrolled down to read stays on what they were reading: what arrives
  // lands above them, and the scroll moves by as much.
  const atTop = viewer.scrollTop <= 24;
  const above = viewer.scrollTop;
  const below = viewer.scrollHeight - above;
  const atEnd = below - viewer.clientHeight <= 24;
  viewer.classList.toggle('raw', raw);
  viewer.replaceChildren();
  liveBox = undefined;
  unmarked = {};
  for (const sub of subs.values()) sub.node = undefined;
  drawnSubs = subIds();
  let matches = 0;
  if (raw) {
    matches = markInto(viewer, text, marks.plain, needle);
  } else {
    const { leaks, wants } = leaksFor(chosen, body);
    const all = { plain: marks.plain.concat(wants), model: marks.model.concat(wants) };
    const shown = conversation(items, all, needle, leaks, placement(items));
    viewer.append(...shown.nodes);
    matches = shown.matches;
    restoreScrolls(viewer);
  }
  mainMatches = matches;
  beyond = raw ? [] : outside(body, marks.plain, shownBody.rest);
  foundAt = 0;
  showMatches();
  const first = needle ? viewer.querySelector('mark[data-type=found]') : null;
  if (first && place === 'find') {
    first.classList.add('at');
    first.scrollIntoView({ block: 'center' });
  } else if (oldestFirst && !raw) {
    // The newest is at the end here, and what arrives lands below the reader.
    viewer.scrollTop = place === 'top' || atEnd ? viewer.scrollHeight : above;
  } else if (place === 'top' || atTop) {
    viewer.scrollTop = 0;
  } else {
    viewer.scrollTop = viewer.scrollHeight - below;
  }
}

for (const button of document.querySelectorAll('.view'))
  button.addEventListener('click', () => {
    view = button.dataset.view;
    showText('top');
  });
function renderOrder() {
  byId('order').textContent = oldestFirst ? 'Oldest first' : 'Newest first';
  byId('order').title = oldestFirst ? 'Put the newest on top' : 'Read it in the order it was said';
}
renderOrder();
byId('order').addEventListener('click', () => {
  oldestFirst = !oldestFirst;
  localStorage.setItem('ithildin.order', oldestFirst ? 'oldest' : 'newest');
  renderOrder();
  showText('top');
});
// Enter goes to the next match and Shift+Enter to the one before, round.
function stepFound(by) {
  const viewer = byId('viewer');
  const marks = [...viewer.querySelectorAll('mark[data-type=found]')];
  if (marks.length === 0) return;
  foundAt = (foundAt + by + marks.length) % marks.length;
  const mark = marks[foundAt];
  for (const at of viewer.querySelectorAll('mark.at')) at.classList.remove('at');
  for (let open = mark.closest('details'); open; open = open.parentElement.closest('details'))
    open.open = true;
  void mark.offsetWidth;
  mark.classList.add('at');
  mark.scrollIntoView({ block: 'center' });
  byId('detail_count').textContent = (foundAt + 1) + ' of ' + plural(marks.length, 'match');
}
byId('detail_search').addEventListener('keydown', (event) => {
  if (event.key !== 'Enter') return;
  event.preventDefault();
  stepFound(event.shiftKey ? -1 : 1);
});
let searching;
byId('detail_search').addEventListener('input', () => {
  clearTimeout(searching);
  if ((texts.get(shownId) || '').length <= SEARCH_WAIT_CHARS) showText('find');
  else searching = setTimeout(() => showText('find'), SEARCH_WAIT_MS);
});
for (const section of document.querySelectorAll('.section')) {
  const key = 'ithildin.' + section.id;
  const saved = localStorage.getItem(key);
  if (saved !== null) section.open = saved === 'open';
  section.addEventListener('toggle', () =>
    localStorage.setItem(key, section.open ? 'open' : 'closed'));
}
resizable(byId('grip'));
// Off the list, it takes the newest-first order again.
byId('sessions').addEventListener('mouseleave', renderSessions);
const verdictEl = byId('verdict');
verdictEl.addEventListener('click', () =>
  goTo(feed.find((entry) => entry.type === 'leaked')));
verdictEl.addEventListener('keydown', (event) => {
  if (event.key !== 'Enter' && event.key !== ' ') return;
  const leak = feed.find((entry) => entry.type === 'leaked');
  if (!leak) return;
  event.preventDefault();
  goTo(leak);
});
offerNotifications();
// One poll at a time: a second one started while the first still loads a
// conversation would ask from the same place and add its entries twice.
let polling = false;
let skipped = 0;
async function tick() {
  if (polling) return;
  if (document.hidden && ++skipped < HIDDEN_POLLS) return;
  skipped = 0;
  polling = true;
  try {
    await poll();
  } finally {
    polling = false;
  }
}
tick();
setInterval(tick, POLL_MS);
setInterval(() => document.hidden || polling || readReply().catch(() => {}), REPLY_MS);
setInterval(() => lastStats && renderStats(lastStats, lastWatch), 60000);
</script>
</body>
</html>
`;
