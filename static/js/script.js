// Small page interactions. No secrets or keys ever live in this file.
"use strict";

// Show dates in the visitor's own time zone.
document.querySelectorAll("time[datetime]").forEach((element) => {
  element.textContent = new Date(element.dateTime).toLocaleString(undefined, {
    dateStyle: "medium", timeStyle: "short",
  });
});

// Show / hide password.
document.querySelectorAll("[data-toggle-password]").forEach((button) => {
  button.addEventListener("click", () => {
    const input = document.getElementById(button.dataset.togglePassword);
    const hidden = input.type === "password";
    input.type = hidden ? "text" : "password";
    button.textContent = hidden ? "Hide" : "Show";
  });
});

// Friendly form checks. The server checks everything again.
document.querySelectorAll("form.needs-check").forEach((form) => {
  const repeat = form.querySelector("[data-match]");
  form.addEventListener("input", () => {
    if (!repeat) return;
    const original = document.getElementById(repeat.dataset.match);
    repeat.setCustomValidity(repeat.value === original.value ? "" : "The passwords do not match.");
  });
  form.addEventListener("submit", (event) => {
    if (!form.checkValidity()) {
      event.preventDefault();
      form.reportValidity();
    }
    form.classList.add("was-validated");
  });
});

// Character counter.
document.querySelectorAll("[data-counter]").forEach((field) => {
  const output = document.getElementById(field.dataset.counter);
  const update = () => { output.textContent = field.value.length; };
  field.addEventListener("input", update);
  update();
});

// Warn before leaving an editor with unsaved text.
document.querySelectorAll("[data-warn-unsaved]").forEach((form) => {
  let changed = false;
  form.addEventListener("input", () => { changed = true; });
  form.addEventListener("submit", (event) => {
    if (!event.defaultPrevented) changed = false;
  });
  window.addEventListener("beforeunload", (event) => {
    if (changed) event.preventDefault();
  });
});

// Point the shared delete dialog at the chosen note.
const deleteModal = document.getElementById("deleteModal");
if (deleteModal) {
  deleteModal.addEventListener("show.bs.modal", (event) => {
    document.getElementById("deleteForm").action = event.relatedTarget.dataset.deleteUrl;
  });
}

// Filter the visible list while typing.
const filter = document.querySelector("[data-live-filter]");
const noMatch = document.querySelector("[data-no-match]");
if (filter && noMatch && !filter.value) {
  filter.addEventListener("input", () => {
    const needle = filter.value.trim().toLowerCase();
    let visible = 0;
    document.querySelectorAll(".note-row").forEach((row) => {
      const match = row.dataset.title.toLowerCase().includes(needle);
      row.classList.toggle("d-none", !match);
      if (match) visible += 1;
    });
    noMatch.classList.toggle("d-none", visible > 0);
  });
}
