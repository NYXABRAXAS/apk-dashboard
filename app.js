document.addEventListener("click", (event) => {
  const trigger = event.target.closest("[data-copy-text]");
  if (!trigger) {
    return;
  }

  const text = trigger.getAttribute("data-copy-text");
  if (!text) {
    return;
  }

  navigator.clipboard.writeText(text).then(() => {
    const previous = trigger.textContent;
    if (trigger.tagName === "BUTTON") {
      trigger.textContent = "Copied";
      setTimeout(() => {
        trigger.textContent = previous;
      }, 1200);
    }
  });
});
