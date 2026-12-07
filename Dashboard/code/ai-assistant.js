(() => {
  "use strict";

  const form = document.getElementById("assistantForm");
  if (!form) return;

  const input = document.getElementById("assistantInput");
  const messagesElement = document.getElementById("assistantMessages");
  const statusElement = document.getElementById("assistantStatus");
  const errorElement = document.getElementById("assistantError");
  const sendButton = document.getElementById("assistantSend");
  const history = [];
  let sending = false;

  function addMessage(role, content) {
    const message = document.createElement("div");
    message.className = "assistant-message";
    message.dataset.role = role;
    message.textContent = content;
    messagesElement.append(message);
    messagesElement.scrollTop = messagesElement.scrollHeight;
  }

  function setLoading(value) {
    sending = value;
    input.disabled = value;
    sendButton.disabled = value;
    statusElement.dataset.state = value ? "loading" : "ready";
    statusElement.textContent = value ? "Thinking…" : "Ready";
  }

  async function sendMessage(content) {
    const userMessage = { role: "user", content };
    history.push(userMessage);
    addMessage("user", content);
    errorElement.hidden = true;
    setLoading(true);

    try {
      const apiOrigin = new URL(window.location.origin);
      apiOrigin.port = "8765";
      const response = await fetch(new URL("/api/assistant/chat", apiOrigin), {
        method: "POST",
        credentials: "include",
        cache: "no-store",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ messages: history }),
      });
      let payload;
      try {
        payload = await response.json();
      } catch {
        throw new Error("The assistant service returned an invalid response.");
      }
      if (!response.ok) throw new Error(payload.error || "The assistant service could not complete the request.");
      if (typeof payload.reply !== "string" || !payload.reply.trim()) {
        throw new Error("The assistant service returned no response.");
      }
      history.push({ role: "assistant", content: payload.reply });
      addMessage("assistant", payload.reply);
    } catch (error) {
      history.pop();
      errorElement.textContent = error.message || "Unable to contact the assistant service.";
      errorElement.hidden = false;
      statusElement.textContent = "Unavailable";
    } finally {
      setLoading(false);
      input.focus();
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const content = input.value.trim();
    if (!content || sending) return;
    input.value = "";
    sendMessage(content);
  });

  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      form.requestSubmit();
    }
  });

  document.getElementById("clearConversation").addEventListener("click", () => {
    if (sending) return;
    history.length = 0;
    messagesElement.replaceChildren();
    const welcome = document.createElement("div");
    welcome.className = "assistant-welcome";
    const avatar = document.createElement("span");
    avatar.className = "assistant-avatar";
    avatar.setAttribute("aria-hidden", "true");
    avatar.textContent = "S";
    const copy = document.createElement("div");
    const heading = document.createElement("strong");
    heading.textContent = "SPIDY Assistant";
    const description = document.createElement("p");
    description.textContent = "Ask about cloud misconfigurations, findings, IAM security, incident context, or remediation options.";
    copy.append(heading, description);
    welcome.append(avatar, copy);
    messagesElement.append(welcome);
    errorElement.hidden = true;
    statusElement.textContent = "Ready";
  });
})();
