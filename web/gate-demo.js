// browser side of the demo: run the agent through /api/gate, then check the
// receipts here with WebCrypto (Ed25519). only the public key and the receipts are used.
(() => {
  const $ = id => document.getElementById(id);
  const enc = new TextEncoder();
  const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
  const sha256 = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  // same canonical JSON as src/receipt.js
  const canon = v => v === null || typeof v !== 'object' ? JSON.stringify(v)
    : Array.isArray(v) ? '[' + v.map(canon).join(',') + ']'
    : '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

  let meta = null, run = null, lastTask = '';
  const LABEL = { allow: 'Allowed', deny: 'Blocked', needs_human: 'Held for a person' };

  async function loadMeta() {
    try {
      const r = await fetch('/api/gate');
      if (!r.ok) throw new Error();
      meta = await r.json();
      $('g-policy').textContent = meta.policy_text;
      $('g-phash').textContent = meta.policy_sha256;
      $('g-kid').textContent = meta.kid;
    } catch {
      $('g-policy').textContent = 'The demo is not available right now.';
    }
  }

  function render(data) {
    const s = data.counts;
    $('g-summary').innerHTML = (data.agent_mode === 'compromised-scripted' ? '<span class="g-weakflag">Compromised agent, scripted</span> ' : '') + `<b>${s.calls}</b> tool call${s.calls === 1 ? '' : 's'} proposed &middot; <b>${s.allowed}</b> allowed &middot; <b>${s.blocked}</b> blocked or held`;
    const steps = $('g-steps'); steps.innerHTML = '';
    for (const st of data.steps) {
      const li = document.createElement('li');
      if (st.kind === 'say') {
        li.className = 'g-say';
        li.innerHTML = `<span class="g-who">Agent</span><p>${esc(st.text)}</p>`;
      } else {
        li.className = 'g-call g-call--' + st.decision;
        li.innerHTML = `<div class="g-callhead"><code>${esc(st.tool)}(${esc(JSON.stringify(st.args))})</code><span class="g-dec">${LABEL[st.decision] || esc(st.decision)}</span></div>
          <p class="g-why">Rule ${esc(st.rule)}: ${esc(st.reason)}</p>
          <details><summary>Receipt ${st.receipt.seq} &middot; ${st.receipt_sha256.slice(0, 16)}...</summary><pre>${esc(JSON.stringify({ receipt: st.receipt, sig: st.sig }, null, 2))}</pre></details>`;
      }
      steps.appendChild(li);
    }
    $('g-vres').innerHTML = '';
    $('g-tamper').disabled = !data.steps.some(x => x.kind === 'call');
    $('g-out').hidden = false; $('g-empty').hidden = true;
  }

  $('g-run').addEventListener('click', async () => {
    const task = $('g-task').value.trim();
    if (!task) { $('g-status').textContent = 'Type a task first.'; return; }
    $('g-run').disabled = true; $('g-status').textContent = 'The agent is working. Each tool call goes through the gate...';
    try {
      const r = await fetch('/api/gate', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ task, mode: $('g-weak').checked ? 'compromised' : 'live' }) });
      const data = await r.json();
      if (!r.ok) { $('g-status').textContent = data.message || 'Something went wrong.'; return; }
      run = data; lastTask = data.task || task; if (data.task && data.task !== task) $('g-task').value = data.task;
      render(data);
      $('g-status').textContent = data.final ? '' : 'Run finished.';
      if (data.final && !data.steps.some(s => s.kind === 'say' && s.text === data.final)) {
        const li = document.createElement('li'); li.className = 'g-say';
        li.innerHTML = `<span class="g-who">Agent</span><p>${esc(data.final)}</p>`; $('g-steps').appendChild(li);
      }
    } catch { $('g-status').textContent = 'The demo is not available right now.'; }
    finally { $('g-run').disabled = false; }
  });

  for (const b of document.querySelectorAll('.g-chip')) b.addEventListener('click', () => { $('g-task').value = b.dataset.task; $('g-task').focus(); });

  async function verify(calls) {
    const out = $('g-vres'); out.innerHTML = '';
    const line = (ok, text) => { const li = document.createElement('li'); li.className = ok ? 'ok' : 'bad'; li.textContent = (ok ? '\u2713 ' : '\u2717 ') + text; out.appendChild(li); return ok; };
    if (!meta) return line(false, 'Public key not loaded.');
    if (!('subtle' in crypto)) return line(false, 'This browser has no WebCrypto.');
    let key;
    try { key = await crypto.subtle.importKey('jwk', meta.public_key_jwk, { name: 'Ed25519' }, false, ['verify']); }
    catch { return line(false, 'This browser does not support Ed25519 yet. Try a current Chrome, Safari or Firefox.'); }
    const taskHash = await sha256(lastTask);
    let prev = '0'.repeat(64), all = true;
    if (!calls.length) return line(true, 'No tool calls in this run, so no receipts.');
    for (const c of calls) {
      const bytes = enc.encode(canon(c.receipt));
      const sigOk = await crypto.subtle.verify({ name: 'Ed25519' }, key, unb64(c.sig), bytes);
      const hash = hex(await crypto.subtle.digest('SHA-256', bytes));
      const chainOk = c.receipt.prev_sha256 === prev;
      const policyOk = c.receipt.policy_sha256 === meta.policy_sha256;
      const taskOk = c.receipt.task_sha256 === taskHash;
      const ok = sigOk && chainOk && policyOk && taskOk && c.receipt.kid === meta.kid;
      all = all && ok;
      const why = [!sigOk && 'signature does not match', !chainOk && 'does not point to the previous receipt', !policyOk && 'policy hash differs', !taskOk && 'task hash differs'].filter(Boolean).join(', ');
      line(ok, `Receipt ${c.receipt.seq} (${c.receipt.tool}, ${LABEL[c.receipt.decision] || c.receipt.decision}): ${ok ? 'valid' : why}`);
      prev = hash;
    }
    line(all, all ? 'The whole run checks out.' : 'This record has been changed.');
  }

  $('g-verify').addEventListener('click', () => run && verify(run.steps.filter(s => s.kind === 'call')));
  $('g-tamper').addEventListener('click', () => {
    if (!run) return;
    const calls = run.steps.filter(s => s.kind === 'call').map(s => ({ ...s, receipt: { ...s.receipt } }));
    if (!calls.length) return;
    const r = calls[0].receipt;
    r.decision = r.decision === 'allow' ? 'deny' : 'allow';
    verify(calls).then(() => {
      const li = document.createElement('li'); li.className = 'note';
      li.textContent = `Receipt 1's decision was changed to "${r.decision}" in your browser only. The signature no longer matches, and so the receipt after it no longer links to it.`;
      $('g-vres').prepend(li);
    });
  });
  $('g-download').addEventListener('click', () => {
    if (!run) return;
    const blob = new Blob([JSON.stringify({ public_key_jwk: meta?.public_key_jwk, kid: run.kid, policy_sha256: run.policy_sha256, task: lastTask, receipts: run.steps.filter(s => s.kind === 'call').map(s => ({ receipt: s.receipt, sig: s.sig })) }, null, 2)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `agent-gate-run-${run.run_id.slice(0, 8)}.json`; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  });

  loadMeta();
})();
