"use strict";
// File and user names come from other people, so they only ever go into textContent.
const $ = (id) => document.getElementById(id);
const PAGE = 500; // rows added at a time, so that a big space stays quick

let files = [], shown = [], rows = 0;
let folder = ""; // the one on the screen, like "trip/old"
let spaces = [], current = null, me = null, mode = "login", waiting = "";
let phone = false; // where folders cannot be picked

/** Calls a command of the app. */
async function invoke(...call) {
  const ask = window.__TAURI__.core.invoke;
  // On Android, tao before 0.37.3 can miss that an answer is ready, mostly after another app's
  // screen, and keeps it until the next one. So ask for something small until it is here.
  const nudge = navigator.userAgent.includes("Android") && setInterval(ask, 500, "phone");
  try {
    return await ask(...call);
  } finally {
    clearInterval(nudge);
  }
}

/** Runs `action` with every control disabled. Errors go to `where`. Returns false if it failed. */
async function run(where, text, action) {
  const controls = [...document.querySelectorAll("button, input")].filter((c) => !c.disabled);
  const focused = document.activeElement;
  for (const c of controls) c.disabled = true;
  where.textContent = "";
  if (where === $("message")) where.hidden = true;
  waiting = text;
  const slow = setTimeout(() => progress(waiting), 300);
  try {
    await action();
    return true;
  } catch (e) {
    say(where, String(e), true);
    return false;
  } finally {
    clearTimeout(slow);
    $("progress").hidden = true;
    for (const c of controls) c.disabled = false;
    if (focused?.isConnected) focused.focus();
  }
}

function progress(text) {
  $("progress").textContent = text;
  $("progress").hidden = false;
}

function say(where, text, error = false) {
  where.textContent = text;
  where.hidden = false;
  where.classList.toggle("error", error);
}

const main = (text, action) => run($("message"), text, action);
const errorIn = (id) => $(id).querySelector(".error");

function button(text, action, className = "") {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = text;
  b.className = className;
  b.onclick = action;
  return b;
}

function item(...children) {
  const li = document.createElement("li");
  li.append(...children);
  return li;
}

/** Asks in our own dialog, because `confirm()` can't list files. */
function confirmed(question, yes, details = [], danger = true) {
  const dialog = $("confirm-dialog");
  $("question").textContent = question;
  $("yes").textContent = yes;
  $("yes").className = danger ? "danger" : "primary";
  $("details").replaceChildren(...details.map((d) => item(d)));
  dialog.returnValue = "";
  dialog.showModal();
  return new Promise((done) => {
    $("yes").onclick = () => dialog.close("yes");
    dialog.onclose = () => done(dialog.returnValue === "yes");
  });
}

// --- files ---

function size(bytes) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (bytes >= 1000 && i < units.length - 1) { bytes /= 1000; i++; }
  return `${i && bytes < 10 ? bytes.toFixed(1) : Math.round(bytes)} ${units[i]}`;
}

function show(list, summary) {
  shown = list;
  rows = 0;
  $("files").replaceChildren();
  $("summary").textContent = summary;
  $("scroll").scrollTop = 0;
  showMore();
}

function showMore() {
  const mine = current?.members != null;
  for (const file of shown.slice(rows, rows + PAGE)) {
    const tr = document.createElement("tr");
    const cells = [0, 1, 2].map(() => tr.insertCell());
    cells[0].append(file.files ? button(file.shown, () => openFolder(file.name), "folder") : file.shown);
    cells[1].textContent = size(file.size);
    cells[2].append(button("Download", () => (file.files ? downloadFolder : download)(file)));
    cells[2].lastChild.hidden = phone && !!file.files;
    if (mine) cells[2].append(button("Delete", () => remove(file), "danger"));
    $("files").append(tr);
  }
  rows = Math.min(rows + PAGE, shown.length);
  $("more").hidden = rows >= shown.length;
  $("more").textContent = `Show more (${shown.length - rows} left)`;
}

/** Shows the current folder, or the closest one above it that still exists. */
function showAll(list = files) {
  files = list;
  $("search").value = "";
  while (folder && !files.some((f) => f.name.startsWith(folder + "/"))) folder = parent(folder);
  const start = folder && folder + "/";
  const inside = files.filter((f) => f.name.startsWith(start));
  const folders = new Map(), single = [];
  for (const file of inside) {
    const end = file.name.indexOf("/", start.length);
    // Both names have the same length, because only single characters get replaced.
    if (end < 0) { single.push({ ...file, shown: file.shown.slice(start.length) }); continue; }
    const name = file.name.slice(0, end);
    if (!folders.has(name)) folders.set(name, { name, shown: file.shown.slice(start.length, end), size: 0, files: [] });
    folders.get(name).size += file.size;
    folders.get(name).files.push(file.name);
  }
  showPath();
  show([...folders.values(), ...single], inside.length ? counted(inside.length) : phone ? "No files here yet." : "No files here yet. Drop some here, or use the buttons above.");
}

const counted = (n) => (n === 1 ? "1 file" : `${n} files`);
const parent = (path) => path.slice(0, Math.max(path.lastIndexOf("/"), 0));

function openFolder(path) {
  folder = path;
  showAll();
}

/** The folders above the current one, to go back to. */
function showPath() {
  const steps = [];
  for (let path = folder; path; path = parent(path)) steps.unshift(path);
  const shownAs = files.find((f) => f.name.startsWith(folder + "/"))?.shown ?? "";
  $("path").hidden = !folder;
  $("path").replaceChildren();
  if (!folder) return;
  $("path").append(item(button(current?.label ?? "", () => openFolder(""), "link")), ...steps.map((path) => {
    const name = shownAs.slice(path.lastIndexOf("/") + 1, path.length);
    const step = button(name, () => openFolder(path), "link");
    if (path === folder) step.setAttribute("aria-current", "location");
    return item(step);
  }));
}

function download(file) {
  main("Downloading…", async () => {
    if (await invoke("download", { name: file.name })) say($("message"), `Saved ${file.shown}`);
  });
}

function downloadFolder(file) {
  main("Downloading…", async () => {
    const path = await invoke("download_folder", { folder: file.name });
    if (path) say($("message"), `Saved ${counted(file.files.length)} in ${path}`);
  });
}

async function remove(file) {
  if (file.files && !await confirmed(`Move the folder ${file.shown}, with ${counted(file.files.length)}, to the bin?`, "Move to the bin")) return;
  main("Deleting…", async () => {
    showAll(await invoke("remove", { names: file.files ?? [file.name] }));
    say($("message"), `${file.shown} is in the bin now.`);
  });
}

// --- bin ---

async function showBin() {
  const bin = await invoke("bin");
  const shared = current.members.length ? " People you share this space with can still open them." : "";
  $("bin-note").textContent = bin.length ? `Deleted files and replaced versions stay here until you delete them for good.${shared}` : "The bin is empty.";
  $("empty-bin").hidden = !bin.length;
  $("binned").replaceChildren(...bin.slice(0, PAGE).map((file) => {
    const about = document.createElement("span");
    const when = document.createElement("small");
    when.textContent = `${file.replaced ? "Replaced" : "Deleted"} ${new Date(file.at * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}, ${size(file.size)}`;
    about.append(file.shown, when);
    return item(about, button("Restore", () => restore(file)), button("Delete", () => purge(file), "danger"));
  }));
  if (bin.length > PAGE) $("binned").append(item(`and ${bin.length - PAGE} older ones`));
}

const changeBin = (text, action) => run(errorIn("bin-dialog"), text, async () => { await action(); await showBin(); });

function restore(file) {
  changeBin("Restoring…", async () => {
    showAll(await invoke("restore", { id: file.id }));
    await prepareSearch();
  });
}

async function purge(file) {
  const question = file ? `Delete ${file.shown} for good? This can't be undone.` : "Delete everything in the bin for good? This can't be undone.";
  if (await confirmed(question, "Delete for good")) changeBin("Deleting…", () => invoke("purge", { id: file?.id ?? null }));
}

$("bin").onclick = () => main("Opening…", async () => {
  errorIn("bin-dialog").textContent = "";
  await showBin();
  $("bin-dialog").showModal();
});
$("empty-bin").onclick = () => purge(null);

async function add(from) {
  let picked = null;
  if (!await main("Reading…", async () => { picked = await invoke("pick", { from, into: folder }); }) || !picked) return;
  let skipped = picked.skipped;
  const boxes = picked.mailboxes;
  if (boxes.length && !await confirmed(`The emails in ${boxes.length === 1 ? "this mailbox" : "these mailboxes"} will be added one by one, in the folder Mail, so that you can search them. Those you have already are left out.`, "Add emails", boxes, false)) return;
  if (!picked.count && !boxes.length) return skipped.length ? saySkipped(skipped) : say($("message"), "That folder is empty.");
  const n = picked.replaces.length;
  if (n && !await confirmed(`${n === 1 ? "This file exists" : `These ${n} files exist`} already. Where the contents differ, the old ones go to the bin.`, "Replace", picked.replaces)) return;
  let done;
  const uploaded = await main("Uploading…", async () => {
    done = await invoke("upload");
    skipped = skipped.concat(done.skipped);
    showAll(done.files);
    await prepareSearch();
  });
  if (uploaded) {
    if (skipped.length) saySkipped(skipped);
    else if (boxes.length) say($("message"), `Added ${done.emails[0]} emails to the folder Mail. ${done.emails[1]} were there already.`);
  } else {
    // Files before the error may have been saved.
    const error = $("message").textContent, was = folder;
    if (await openSpace(current.label)) {
      openFolder(was);
      say($("message"), error, true);
    }
  }
}

function saySkipped(skipped) {
  const more = skipped.length > 10 ? [`and ${skipped.length - 10} more`] : [];
  say($("message"), ["Not uploaded:", ...skipped.slice(0, 10), ...more].join("\n"), true);
}

// --- spaces ---

async function loadSpaces() {
  const list = await invoke("spaces");
  spaces = list.readable;
  if (list.warning) say($("message"), list.warning, true);
  const broken = list.unreadable;
  $("unreadable").hidden = !broken.length;
  $("unreadable").textContent = `Can't open a space shared by ${broken.join(", ")}: its keys are damaged or not meant for you.`;
  current = spaces.find((s) => s.label === current?.label) ?? spaces.find((s) => s.label === "main") ?? spaces[0];
  $("spaces").replaceChildren(...spaces.map((s) => {
    const b = button(s.label, () => openSpace(s.label));
    const note = document.createElement("small");
    note.textContent = s.members == null ? "read-only" : s.members.length ? `shared with ${s.members.join(", ")}` : "only you";
    b.append(note);
    if (s === current) b.setAttribute("aria-current", "true");
    return item(b);
  }));
  const mine = current.members != null;
  $("title").textContent = current.label;
  for (const id of ["bin", "people", "add-folder", "add-files"]) $(id).hidden = !mine || (phone && id === "add-folder");
}

function openSpace(label) {
  return main("Opening…", async () => {
    current = { label };
    files = [];
    folder = "";
    showPath();
    show([], "");
    await loadSpaces();
    showAll(await invoke("open_space", { label: current.label }));
    await prepareSearch();
  });
}

/** Gets the words of new files now, so that the server can't tell when you search. */
function prepareSearch() {
  waiting = "Getting ready to search…";
  if (!$("progress").hidden) progress(waiting);
  return invoke("prepare_search");
}

// --- sharing ---

function showPeople() {
  const members = current.members.map((user) => item(user, button("Stop sharing", () => revoke(user), "danger")));
  $("members").replaceChildren(...(members.length ? members : [item("Only you")]));
  $("compare").hidden = true;
  $("share-user").value = "";
}

async function revoke(user) {
  const question = `Stop sharing ${current.label} with ${user}? They can't read anything you add from now on, but may have kept copies of what is there.`;
  if (!await confirmed(question, "Stop sharing")) return;
  run(errorIn("people-dialog"), "Changing keys…", async () => {
    const list = await invoke("revoke", { user });
    await loadSpaces();
    showAll(list);
    showPeople();
    await prepareSearch();
  });
}

$("people").onclick = () => {
  errorIn("people-dialog").textContent = "";
  showPeople();
  $("people-dialog").showModal();
};

$("look-up").onsubmit = (e) => {
  e.preventDefault();
  $("compare").hidden = true;
  run(errorIn("people-dialog"), "Looking up…", async () => {
    const user = $("share-user").value.trim();
    $("code").textContent = await invoke("look_up", { user });
    $("compare").hidden = false;
  });
};
// The code on the screen must belong to the name in the box.
$("share-user").oninput = () => { $("compare").hidden = true; };

$("share").onclick = () => run(errorIn("people-dialog"), "Sharing…", async () => {
  await invoke("share");
  await loadSpaces();
  showPeople();
});

// --- account ---

async function enter(account) {
  me = account;
  current = null;
  $("login-form").reset();
  $("login").hidden = true;
  $("app").hidden = false;
  $("account").textContent = me.user;
  await openSpace("main");
}

function leave() {
  for (const d of document.querySelectorAll("dialog[open]")) d.close();
  files = [];
  show([], "");
  $("app").hidden = true;
  $("login").hidden = false;
  $("user").focus();
}

/** What the first screen does: "login", "register" or "recover". */
function setMode(to) {
  mode = to;
  const login = mode === "login", recover = mode === "recover";
  $("again-row").hidden = login;
  $("again").required = !login;
  $("recovery-row").hidden = !recover;
  $("recovery").required = recover;
  $("password-label").textContent = recover ? "New password" : "Password";
  $("login-button").textContent = { login: "Log in", register: "Create account", recover: "Set new password" }[mode];
  $("switch").textContent = login ? "Create an account" : "Back to login";
  $("forgot").hidden = !login;
  if (recover) $("password").value = ""; // a wrong guess, not the new one
  $("again").value = $("recovery").value = "";
  errorIn("login-form").textContent = "";
}

$("switch").onclick = () => setMode(mode === "login" ? "register" : "login");
$("forgot").onclick = () => setMode("recover");

/** Makes a recovery code and shows it. Errors go to `where`. */
async function newRecoveryCode(where, password) {
  if (!await run(where, "Making a recovery code…", async () => { $("recovery-code").textContent = await invoke("new_recovery_code", { password }); })) return false;
  $("recovery-dialog").showModal();
  return true;
}
$("recovery-dialog").onclose = () => { $("recovery-code").textContent = ""; };

$("recovery-form").onsubmit = async (e) => {
  e.preventDefault();
  if (await newRecoveryCode(errorIn("account-dialog"), $("recovery-password").value)) $("recovery-form").reset();
};

$("login-form").onsubmit = async (e) => {
  e.preventDefault();
  const error = errorIn("login-form");
  if (mode !== "login" && $("password").value !== $("again").value) return say(error, "The passwords differ.", true);
  const login = { server: $("server").value.trim(), user: $("user").value.trim(), password: $("password").value };
  if (mode === "recover") login.code = $("recovery").value;
  const did = mode;
  let account;
  if (!await run(error, "Checking…", async () => { account = await invoke(mode, login); })) return;
  setMode("login");
  await enter(account);
  if (did === "recover") say($("message"), "New password set. Every other device is logged out. Your recovery code still works.");
  if (did === "register" && !await newRecoveryCode($("message"), login.password)) {
    $("message").textContent += ". Your account works, but has no recovery code yet. Click your name to make one.";
  }
};

$("account").onclick = () => {
  $("account-user").textContent = me.user;
  $("account-server").textContent = me.server;
  $("my-code").textContent = me.code;
  $("password-form").reset();
  $("recovery-form").reset();
  for (const d of document.querySelectorAll("#account-dialog details")) d.open = false;
  errorIn("account-dialog").textContent = "";
  $("account-dialog").showModal();
};

$("password-form").onsubmit = async (e) => {
  e.preventDefault();
  const error = errorIn("account-dialog");
  if ($("new").value !== $("new-again").value) return say(error, "The new passwords differ.", true);
  const passwords = { old: $("old").value, new: $("new").value };
  let account;
  if (await run(error, "Changing…", async () => { account = await invoke("change_password", passwords); })) {
    $("account-dialog").close();
    await enter(account);
    say($("message"), "Password changed. Every other device is logged out. Your recovery code is still the same.");
  }
};

$("logout").onclick = async () => {
  let problem = "";
  await run(errorIn("account-dialog"), "Logging out…", () => invoke("logout").catch((e) => { problem = String(e); }));
  leave();
  if (problem) say(errorIn("login-form"), problem, true);
};

// --- the rest ---

$("new-space").onclick = () => {
  $("space-form").reset();
  errorIn("space-dialog").textContent = "";
  $("space-dialog").showModal();
};

$("space-form").onsubmit = async (e) => {
  e.preventDefault();
  const name = $("space-name").value.trim();
  if (await run(errorIn("space-dialog"), "Creating…", () => invoke("create_space", { name }))) {
    $("space-dialog").close();
    openSpace(name);
  }
};

$("search-form").onsubmit = (e) => {
  e.preventDefault();
  const text = $("search").value;
  if (!text.trim()) return showAll();
  main("Searching…", async () => {
    const found = await invoke("search", { text });
    const names = new Set(found.names);
    const list = files.filter((f) => names.has(f.name));
    const count = list.length === 1 ? "1 file matches" : `${list.length} files match`;
    $("path").hidden = true;
    show(list, `${count} ${found.words.join(" and ")}`);
  });
};
$("search").oninput = () => { if (!$("search").value) showAll(); };

$("add-files").onclick = () => add("files");
$("add-folder").onclick = () => add("folders");
$("more").onclick = showMore;
for (const b of document.querySelectorAll(".close")) b.onclick = () => b.closest("dialog").close();

const { listen } = window.__TAURI__.event;
listen("progress", ({ payload: [doing, done, total] }) => progress(total ? `${doing} ${done + 1} of ${total}…` : `Adding emails, ${done} so far…`));

const canDrop = () => current?.members != null && !$("app").hidden && !$("add-files").disabled && !document.querySelector("dialog[open]");
const dropping = (on) => { $("drop").hidden = !on; };
listen("tauri://drag-enter", () => {
  $("drop").textContent = `Drop to add to ${$("path").lastElementChild?.textContent || current?.label}`;
  dropping(canDrop());
});
listen("tauri://drag-leave", () => dropping(false));
listen("dropped", () => {
  dropping(false);
  if (canDrop()) add("dropped");
});

(async () => {
  let account = null;
  $("login").hidden = false;
  await run(errorIn("login-form"), "Starting…", async () => {
    phone = await invoke("phone");
    if (phone) $("server").value = "https://";
    account = await invoke("resume");
  });
  if (account) enter(account);
  else $("user").focus();
})();
