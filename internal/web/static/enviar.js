"use strict";
// Página de envio. Regras: o segredo, a senha, o token e a chave nunca são
// gravados nem registrados; só o texto cifrado vai para o servidor.

const $ = (id) => document.getElementById(id);
let uncopied = false;

function problem(id, message, field) {
  $(id).textContent = message;
  $(id).hidden = !message;
  if (message && field) $(field).focus();
}

async function start() {
  try {
    const go = new Go();
    const wasm = await WebAssembly.instantiateStreaming(fetch("web/burnbox.wasm"), go.importObject);
    go.run(wasm.instance);
  } catch {
    return problem("form-error", "Não foi possível carregar a página. Atualize o navegador ou recarregue.");
  }
  // Sem HTTPS o link não serviria (e o caminho até aqui não é seguro).
  if (location.protocol !== "https:" && !["localhost", "127.0.0.1", "[::1]"].includes(location.hostname)) {
    return problem("form-error", "Abra esta página por HTTPS. Sem isso, o envio fica desativado.");
  }
  $("create").disabled = false;
}

function explain(status) {
  if (status === 413) return "O segredo é grande demais para este servidor.";
  if (status === 422) return "O servidor não aceita essa validade ou quantidade de leituras. Escolha um valor menor.";
  if (status === 429) return "Muitas tentativas. Espere um minuto e tente de novo.";
  if (status === 503) return "O servidor está sem espaço. Tente mais tarde.";
  return "Não foi possível falar com o servidor. Confira sua conexão e tente de novo.";
}

async function create(event) {
  event.preventDefault();
  problem("secret-error", "");
  problem("form-error", "");
  $("secret").removeAttribute("aria-invalid");
  const text = $("secret").value;
  if (!text) return secretProblem("Escreva o segredo antes de criar o link.");

  $("create").disabled = true;
  $("status").textContent = "Cifrando…";
  // Deixa a tela atualizar antes do cálculo da senha, que é propositalmente lento.
  await new Promise((done) => setTimeout(done, 30));

  const data = new TextEncoder().encode(text);
  const password = $("password").value;
  const sealed = burnboxSeal(data, password);
  data.fill(0);
  if (sealed.error) {
    idle();
    return secretProblem(sealed.error === "too_large"
      ? "O segredo é grande demais. O limite é de cerca de 64 mil caracteres."
      : "Não foi possível cifrar o segredo.");
  }

  const views = Number($("views").value);
  const headers = { "Content-Type": "application/json" };
  const token = $("token").value.trim();
  if (token) headers.Authorization = "Bearer " + token;

  // Validade deixada no padrão não é enviada: quem decide é o servidor, que a
  // reduz ao máximo dele em vez de recusar. A data real aparece no resumo.
  const ttl = $("ttl");
  const body = { payload: sealed.payload, max_views: views };
  if (!ttl.options[ttl.selectedIndex].defaultSelected) body.ttl_seconds = Number(ttl.value);

  let created;
  try {
    const response = await fetch("v1/secrets", {
      method: "POST", headers, cache: "no-store", credentials: "omit", redirect: "error", referrerPolicy: "no-referrer",
      body: JSON.stringify(body),
    });
    if (!response.ok) throw Object.assign(new Error("api"), { status: response.status });
    created = await response.json();
  } catch (error) {
    idle();
    if (error.status === 401) {
      $("token-field").hidden = false;
      return problem("form-error", token ? "Token incorreto." : "Informe o token de criação.", "token");
    }
    return problem("form-error", explain(error.status));
  }

  const built = burnboxLink(new URL(".", location.href).href, created.id, sealed.key);
  idle();
  if (built.error) return problem("form-error", "Não foi possível montar o link.");
  show(built.link, created.expires_at, views, password !== "");
}

function secretProblem(message) {
  $("status").textContent = "";
  $("secret").setAttribute("aria-invalid", "true");
  problem("secret-error", message, "secret");
}

function idle() {
  $("create").disabled = false;
  $("status").textContent = "";
}

function show(link, expiresAt, views, hasPassword) {
  uncopied = true;
  $("secret").value = "";
  $("password").value = "";
  const when = new Date(expiresAt).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" });
  $("summary").textContent = `Pode ser lido ${views === 1 ? "1 vez" : views + " vezes"}, até ${when}.` +
    (hasPassword ? " Envie a senha por outro canal." : "");
  $("link").value = link;
  $("title").textContent = "Link criado";
  $("lead").textContent = "Copie agora: ele não aparece de novo depois de sair desta página.";
  $("draft").hidden = true;
  $("done").hidden = false;
  $("title").focus();
}

async function copy() {
  try {
    await navigator.clipboard.writeText($("link").value);
    uncopied = false;
    $("status").textContent = "Link copiado.";
  } catch {
    $("link").select();
    $("status").textContent = "Não deu para copiar. O link está selecionado: use Ctrl+C ou o menu do aparelho.";
  }
}

$("form").addEventListener("submit", create);
$("copy").addEventListener("click", copy);
$("link").addEventListener("copy", () => { uncopied = false; });
$("again").addEventListener("click", () => { uncopied = false; location.reload(); });
$("toggle").addEventListener("click", () => {
  const hidden = $("password").type === "password";
  $("password").type = hidden ? "text" : "password";
  $("toggle").textContent = hidden ? "Ocultar" : "Mostrar";
  $("toggle").setAttribute("aria-pressed", String(hidden));
});
addEventListener("beforeunload", (e) => { if (uncopied) e.preventDefault(); });
// Voltar pelo histórico não pode trazer o que foi digitado.
addEventListener("pagehide", () => {
  for (const id of ["secret", "password", "token", "link"]) $(id).value = "";
});

start();
