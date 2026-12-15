(() => {
  const root = document.querySelector("#passkeys");
  const status = root.querySelector('[role="status"]');
  const login = root.querySelector("#passkey-login");
  const supported = window.isSecureContext && window.PublicKeyCredential && navigator.credentials;
  const buttons = [...root.querySelectorAll("button")];
  function ready() {
    for (const button of buttons) button.disabled = !supported && button.value === "add";
  }
  async function post(action, body) {
    const response = await fetch("/passkeys/" + action, {
      method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": root.dataset.token},
      body: JSON.stringify(body)
    });
    const result = await response.json().catch(() => null);
    if (!response.ok || !result) throw new Error(response.status === 429 ? "Too many attempts. Wait a minute." :
      result?.detail || "Request failed. Refresh and try again.");
    return result;
  }
  const decode = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const encode = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  async function run(action, body) {
    buttons.forEach(b => b.disabled = true);
    status.textContent = "Please wait…";
    try {
      const options = await post(action, body);
      if (action !== "remove") {
        options.challenge = decode(options.challenge);
        if (options.user) options.user.id = decode(options.user.id);
        for (const c of options.excludeCredentials || []) c.id = decode(c.id);
        const key = action === "add" ? await navigator.credentials.create({publicKey: options})
          : await navigator.credentials.get({publicKey: options});
        const response = {};
        for (const field of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {
          if (key.response[field]) response[field] = encode(key.response[field]);
        }
        await post("finish", {id: key.id, rawId: encode(key.rawId), type: key.type, response});
      }
      if (login) location.assign("/dashboard");
      else {
        history.replaceState(null, "", "/profile#passkeys");
        location.reload();
      }
    } catch (error) {
      status.textContent = error.name === "NotAllowedError" ? "Passkey request canceled or timed out." :
        error.name === "InvalidStateError" ? "This passkey is already registered." : error.message;
      ready();
    }
  }
  if (login) {
    root.hidden = !supported;
    login.onclick = () => run("login", {});
  } else {
    ready();
    if (!supported) status.textContent = "Use a passkey-compatible browser to add a passkey.";
    root.querySelector("form").onsubmit = event => {
      event.preventDefault();
      const value = event.submitter.value;
      const body = Object.fromEntries(new FormData(event.target));
      if (value !== "add") {
        if (!confirm("Remove this passkey from your account?")) return;
        body.id = Number(value);
      }
      event.target.reset();
      run(value === "add" ? "add" : "remove", body);
    };
  }
})();
