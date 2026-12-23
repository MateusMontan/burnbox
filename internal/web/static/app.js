"use strict";
// Página de leitura. Regras: nada é consumido sem um clique; a chave e o segredo
// nunca são enviados, gravados ou registrados; todo texto entra por textContent/value.

const $ = (id) => document.getElementById(id);
const href = location.href; // guarda a chave antes de limpar a barra de endereço
let id = "";
let payload = null;          // texto cifrado já retirado do servidor
let bytes = null;            // segredo decifrado
let needsPassword = false;
let unsaved = false;

function show(title, lead) {
  $("title").textContent = title;
  $("lead").textContent = lead;
  document.title = title + " · burnbox";
}

function stop(title, lead, canRetry) {
  $("sealed").hidden = true;
  $("status").textContent = "";
  $("retry").hidden = !canRetry;
  show(title, lead);
  $("title").focus();
}

const gone = () => stop("Este segredo não está mais disponível",
  "Ele já foi lido, expirou ou o link está errado. Peça um novo link a quem enviou.");

async function api(method, path) {
  const response = await fetch("../v1/secrets/" + path, {
    method, cache: "no-store", credentials: "omit", redirect: "error", referrerPolicy: "no-referrer",
  });
  if (!response.ok) throw Object.assign(new Error("api"), { status: response.status });
  return response.json();
}

function failure(error) {
  if (error.status === 404) return gone();
  const busy = error.status === 429;
  stop(busy ? "Muitas tentativas" : "Não foi possível falar com o servidor",
    busy ? "Espere um minuto e tente de novo." : "Confira sua conexão e tente de novo.", true);
}

async function start() {
  // Recarregar depois de abrir: o link já não tem a chave, e não é um link errado.
  if (history.state?.aberto && !location.hash) {
    return stop("Você já abriu este segredo",
      "Por segurança, ele não aparece de novo depois de recarregar. Se precisar, peça um novo link a quem enviou.");
  }

  try {
    const go = new Go();
    const wasm = await WebAssembly.instantiateStreaming(fetch("../web/burnbox.wasm"), go.importObject);
    go.run(wasm.instance);
  } catch {
    return stop("Não foi possível carregar a página",
      "Atualize o navegador ou recarregue a página. O segredo continua guardado.", true);
  }

  // Sem # no endereço pode ser um segredo cifrado para uma chave pública: a
  // página não tem a chave privada e não pode gastar a leitura.
  if (!location.hash) {
    try {
      const last = location.pathname.split("/").pop();
      if (/^[A-Za-z0-9_-]{22}$/.test(last) && (await api("GET", last)).recipient_key_id) {
        return stop("Este segredo só abre no programa burnbox",
          "Ele foi cifrado para uma chave pública. Use “burnbox read --identity” no computador que tem a sua identidade. Nada foi aberto agora.");
      }
    } catch (error) {
      return failure(error);
    }
  }

  const link = burnboxParse(href);
  if (link.error) {
    return stop("Link incompleto ou inválido",
      "Copie o link inteiro, incluindo tudo depois do sinal #. Nada foi aberto agora.");
  }
  id = link.id;

  try {
    const meta = await api("GET", id);
    if (meta.recipient_key_id) {
      return stop("Este segredo só abre no programa burnbox",
        "Ele foi cifrado para uma chave pública. Nada foi aberto agora.");
    }
    needsPassword = meta.password_required;
    const when = new Date(meta.expires_at).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" });
    const left = meta.views_remaining === 1 ? "Resta 1 leitura." : `Restam ${meta.views_remaining} leituras.`;
    $("expiry").textContent = `${left} Expira em ${when}.`;
  } catch (error) {
    return failure(error);
  }

  show("Alguém enviou um segredo para você",
    "Abra só quando puder copiá-lo. Depois da última leitura ele é apagado do servidor.");
  $("password-field").hidden = !needsPassword;
  $("sealed").hidden = false;
}

async function open(event) {
  event.preventDefault();
  const password = $("password").value;
  $("password-error").hidden = true;
  if (needsPassword && !password) return passwordProblem("Digite a senha para abrir.");

  $("open").disabled = true;
  $("status").textContent = "Abrindo…";
  try {
    if (payload === null) {
      payload = (await api("POST", id + "/consume")).payload;
      unsaved = true; // já saiu do servidor: avisar antes de fechar
      $("expiry").textContent = "O segredo já saiu do servidor e agora está só nesta página.";
    }
  } catch (error) {
    $("open").disabled = false;
    return failure(error);
  }

  // Deixa a tela atualizar antes do cálculo da senha, que é propositalmente lento.
  await new Promise((done) => setTimeout(done, 30));
  const result = burnboxOpen(href, payload, password);
  $("open").disabled = false;
  $("status").textContent = "";

  if (result.error === "password_required") {
    needsPassword = true;
    $("password-field").hidden = false;
    return passwordProblem("Este segredo pede uma senha.");
  }
  if (result.error && needsPassword) {
    return passwordProblem("Senha incorreta. Tente de novo sem fechar nem recarregar esta página.");
  }
  if (result.error) {
    return stop("Não foi possível decifrar o segredo",
      "O link ou o conteúdo está danificado. Peça um novo link a quem enviou.");
  }
  reveal(result.data);
}

function passwordProblem(message) {
  $("status").textContent = "";
  $("password-error").textContent = message;
  $("password-error").hidden = false;
  $("password").setAttribute("aria-invalid", "true");
  $("password").focus();
}

function reveal(data) {
  bytes = data;
  unsaved = true;
  payload = null;
  // Tira a chave do histórico e lembra, nesta aba, que o segredo já foi aberto.
  history.replaceState({ aberto: true }, "", location.pathname);
  $("password").value = "";

  let text = null;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(data);
  } catch { /* conteúdo binário: só download */ }

  $("sealed").hidden = true;
  $("secret").hidden = $("copy").hidden = text === null;
  if (text !== null) {
    $("secret").value = text;
    $("secret").rows = Math.min(14, Math.max(4, text.split("\n").length + 1));
    // Controles e marcas de direção podem fazer o texto parecer diferente do que é.
    if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/.test(text)) {
      $("warning").textContent = "Atenção: o texto contém caracteres invisíveis. Ele pode parecer diferente do que é.";
      $("warning").hidden = false;
    }
  }
  show("Segredo aberto", text === null
    ? "É um arquivo que não dá para mostrar como texto. Baixe-o antes de fechar a página."
    : "Guarde-o agora. Se fechar ou recarregar a página, pode não ser possível vê-lo de novo.");
  $("opened").hidden = false;
  $("title").focus();
}

async function copy() {
  try {
    await navigator.clipboard.writeText($("secret").value);
    unsaved = false;
    $("status").textContent = "Copiado.";
  } catch {
    $("secret").select();
    $("status").textContent = "Não deu para copiar. O texto está selecionado: use Ctrl+C ou o menu do aparelho.";
  }
}

function download() {
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: "segredo.txt" });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  unsaved = false;
  $("status").textContent = "Arquivo baixado.";
}

$("form").addEventListener("submit", open);
$("copy").addEventListener("click", copy);
$("download").addEventListener("click", download);
$("retry").addEventListener("click", () => location.reload());
$("toggle").addEventListener("click", () => {
  const hidden = $("password").type === "password";
  $("password").type = hidden ? "text" : "password";
  $("toggle").textContent = hidden ? "Ocultar" : "Mostrar";
  $("toggle").setAttribute("aria-pressed", String(hidden));
});
addEventListener("beforeunload", (e) => { if (unsaved) e.preventDefault(); });
// Trocar de link na mesma aba muda só o fragmento: recarrega para ler o novo.
addEventListener("hashchange", () => location.reload());

start();
