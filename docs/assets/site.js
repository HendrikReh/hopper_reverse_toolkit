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

const formats = document.querySelector(".formats");
if (formats) {
  const copy = document.querySelector(".copy");
  const label = copy.querySelector("span");
  const buttons = formats.querySelectorAll("button");
  let resetLabel;
  function showExample(selected) {
    for (const button of buttons) {
      button.setAttribute("aria-pressed", String(selected === button));
      document.getElementById(button.getAttribute("aria-controls")).hidden = selected !== button;
    }
    label.textContent = "Copy";
  }
  for (const button of buttons) {
    button.addEventListener("click", () => showExample(button));
  }
  showExample(buttons[0]);
  formats.hidden = false;
  copy.hidden = false;
  copy.addEventListener("click", async () => {
    const code = document.querySelector(".example:not([hidden]) pre code");
    try {
      await navigator.clipboard.writeText(code.textContent);
      label.textContent = "Copied!";
    } catch {
      const selection = window.getSelection();
      selection.selectAllChildren(code);
      label.textContent = "Selected — copy manually";
    }
    clearTimeout(resetLabel);
    resetLabel = setTimeout(() => { label.textContent = "Copy"; }, 2500);
  });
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
