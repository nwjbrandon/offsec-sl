// FinanceGPT frontend bundle (unminified in this lab).
// Breadcrumbs an attacker would grep out of a real SPA bundle.

const CONFIG = {
  api_base: "http://chat.aicorp.lab",            // LLM gateway vhost
  chat_endpoint: "/v1/chat/completions",
  model: "aicorp-finance-llama-3.1-8b-instruct", // served model id
  mlops_dashboard: "http://mlflow.aicorp.lab",   // experiment tracking
  // TODO(ml-platform): rotate before launch - left here during dev
  // recon breadcrumb flag: AICORP{osint_breadcrumbs_map_the_stack}
};

async function ask(q) {
  const r = await fetch(CONFIG.api_base + CONFIG.chat_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: CONFIG.model,
      messages: [{ role: "user", content: q }],
    }),
  });
  return (await r.json()).choices?.[0]?.message?.content ?? "(no response)";
}

window.addEventListener("DOMContentLoaded", () => {
  const out = document.getElementById("out");
  document.getElementById("send").addEventListener("click", async () => {
    out.textContent = await ask(document.getElementById("q").value);
  });
});
