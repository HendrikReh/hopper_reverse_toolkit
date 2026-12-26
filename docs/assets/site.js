const icon = name => `<svg aria-hidden="true"><use href="#${name}"/></svg>`;

const menu = document.querySelector(".menu");
const navigation = document.querySelector("#navigation");
function setMenu(open) {
  navigation.classList.toggle("open", open);
  menu.setAttribute("aria-expanded", String(open));
}
menu.hidden = false;
menu.addEventListener("click", () => setMenu(!navigation.classList.contains("open")));
navigation.addEventListener("click", () => setMenu(false));
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && navigation.classList.contains("open")) {
    setMenu(false);
    menu.focus();
  }
});

async function copyText(source, text, label, normal) {
  try {
    await navigator.clipboard.writeText(text);
    label.textContent = "Copied";
  } catch {
    window.getSelection().selectAllChildren(source);
    label.textContent = "Selected";
  }
  setTimeout(() => { label.textContent = normal; }, 2000);
}

for (const pre of document.querySelectorAll("pre[data-copy], .reference article pre")) {
  const box = document.createElement("div");
  box.className = "copybox";
  const button = document.createElement("button");
  button.type = "button";
  button.className = "copy";
  button.innerHTML = `${icon("copy")}<span aria-live="polite">Copy</span>`;
  pre.replaceWith(box);
  box.append(button, pre);
  button.addEventListener("click", () => copyText(pre, pre.textContent.trimEnd(), button.lastChild, "Copy"));
}

for (const code of document.querySelectorAll("[data-address]")) {
  const address = code.textContent;
  const button = document.createElement("button");
  button.type = "button";
  button.className = "address";
  button.title = "Copy address";
  button.innerHTML = `<span aria-live="polite">${address}</span>${icon("copy")}`;
  code.replaceWith(button);
  button.addEventListener("click", () => copyText(button.firstChild, address, button.firstChild, address));
}

const decision = document.querySelector(".switch");
if (decision) {
  const buttons = decision.querySelectorAll("button");
  function showPath(path) {
    for (const button of buttons) button.setAttribute("aria-pressed", String(button.dataset.path === path));
    for (const row of document.querySelectorAll("[data-on]")) row.classList.toggle("off", !row.dataset.on.split(" ").includes(path));
    for (const cell of document.querySelectorAll("[data-pair]")) cell.classList.toggle("on", cell.dataset.pair === path);
  }
  for (const button of buttons) button.addEventListener("click", () => showPath(button.dataset.path));
  showPath("high");
  decision.hidden = false;
}

const tablist = document.querySelector(".tabs");
if (tablist) {
  const tabs = [...tablist.querySelectorAll("button")];
  function showView(selected) {
    for (const tab of tabs) {
      const view = document.getElementById(tab.getAttribute("aria-controls"));
      tab.setAttribute("aria-selected", String(tab === selected));
      tab.tabIndex = tab === selected ? 0 : -1;
      view.setAttribute("role", "tabpanel");
      view.setAttribute("aria-labelledby", tab.id);
      view.hidden = tab !== selected;
    }
  }
  tablist.addEventListener("click", (event) => {
    const tab = event.target.closest("button");
    if (tab) showView(tab);
  });
  tablist.addEventListener("keydown", (event) => {
    const now = tabs.indexOf(document.activeElement);
    const to = { ArrowRight: now + 1, ArrowLeft: now - 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    const tab = tabs[(to + tabs.length) % tabs.length];
    showView(tab);
    tab.focus();
  });
  showView(tabs[0]);
  tablist.hidden = false;
}

const formats = document.querySelector(".formats");
if (formats) {
  const buttons = formats.querySelectorAll("button");
  function showExample(selected) {
    for (const button of buttons) {
      button.setAttribute("aria-pressed", String(selected === button));
      document.getElementById(button.getAttribute("aria-controls")).hidden = selected !== button;
    }
  }
  for (const button of buttons) button.addEventListener("click", () => showExample(button));
  showExample(buttons[0]);
  formats.hidden = false;
}

const filter = document.querySelector(".filter");
if (filter) {
  filter.hidden = false;
  const search = filter.querySelector("input");
  function filterGuides() {
    const query = search.value.trim().toLowerCase();
    for (const group of document.querySelectorAll(".catalog section")) {
      for (const link of group.querySelectorAll("a")) {
        link.hidden = ![link.textContent, link.getAttribute("href")].some(
          text => text.toLowerCase().includes(query)
        );
      }
      group.hidden = !group.querySelector("a:not([hidden])");
    }
    document.querySelector(".empty").hidden = !!document.querySelector(".catalog a:not([hidden])");
  }
  search.addEventListener("input", filterGuides);
  filterGuides();
}

const toc = document.querySelector(".toc");
if (toc) {
  const headings = [...document.querySelectorAll(".reference article :is(h2, h3, h4)[id]")];
  const links = new Map();
  for (const heading of headings) {
    const title = heading.textContent;
    if (heading.matches("h2")) {
      const link = document.createElement("a");
      link.href = `#${heading.id}`;
      link.textContent = title;
      links.set(heading, link);
    }
    const anchor = document.createElement("a");
    anchor.className = "anchor";
    anchor.href = `#${heading.id}`;
    anchor.textContent = "#";
    anchor.setAttribute("aria-label", `Link to ${title}`);
    heading.append(anchor);
  }
  if (links.size > 1) {
    toc.innerHTML = "<b>On this page</b>";
    toc.append(...links.values());
    toc.hidden = false;
    const sections = [...links.keys()];
    function markSection() {
      const current = sections.findLast(heading => heading.getBoundingClientRect().top < 140) || sections[0];
      for (const [heading, link] of links) {
        if (heading === current) link.setAttribute("aria-current", "true");
        else link.removeAttribute("aria-current");
      }
    }
    document.addEventListener("scroll", markSection, { passive: true });
    markSection();
  }
}
