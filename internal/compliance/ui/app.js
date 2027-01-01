(() => {
  const state = { data: null, catalogs: [], token: sessionStorage.getItem('crakit_triage_token') || '' };

  function headers(extra = {}) {
    const h = { ...extra };
    if (state.token) h['X-Triage-Token'] = state.token;
    return h;
  }

  function toast(msg) {
    const el = document.getElementById('status-msg');
    el.textContent = msg;
    el.classList.remove('hidden');
    setTimeout(() => el.classList.add('hidden'), 3500);
  }

  async function api(path, opts = {}) {
    const res = await fetch('/api/v1/compliance/' + path, {
      ...opts,
      headers: headers(opts.headers || {}),
    });
    if (res.status === 401) {
      document.getElementById('auth-banner').classList.remove('hidden');
      throw new Error('Unauthorized');
    }
    document.getElementById('auth-banner').classList.add('hidden');
    return res;
  }

  async function downloadBlob(path, fallbackName) {
    const res = await api(path);
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: 'HTTP ' + res.status }));
      if (err.issues && err.issues.length) {
        const msg = err.issues.map((i) => `${i.clause} (${i.field}): ${i.message}`).join('\n');
        alert('Blocked by fail-closed CRA validation:\n\n' + msg);
      } else {
        toast('Error: ' + (err.error || res.status));
      }
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fallbackName;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  async function loadAll() {
    const [sRes, cRes] = await Promise.all([api('state'), api('catalogs')]);
    state.data = await sRes.json();
    state.catalogs = (await cRes.json()).catalogs || [];
    renderAll();
  }

  function versionKeys() {
    const out = [];
    const products = state.data?.products || {};
    for (const slug of Object.keys(products).sort()) {
      const vers = products[slug].versions || {};
      for (const ver of Object.keys(vers).sort()) {
        out.push({ slug, ver, prod: products[slug], v: vers[ver] });
      }
    }
    return out;
  }

  function renderLinks() {
    const el = document.getElementById('ext-links');
    const links = state.data?.links || {};
    el.innerHTML = '';
    if (links.dtrack) el.innerHTML += `<a href="${esc(links.dtrack)}" target="_blank" rel="noopener">Dependency-Track</a>`;
    if (links.hawkbit) el.innerHTML += `<a href="${esc(links.hawkbit)}" target="_blank" rel="noopener">hawkBit OTA</a>`;
  }

  function renderProducts() {
    const el = document.getElementById('products-list');
    const items = versionKeys();
    if (!items.length) {
      el.innerHTML = '<div class="card muted">No releases ingested yet. Push a release to <code>POST /v1/release</code> or register a product.</div>';
      return;
    }
    el.innerHTML = items.map(({ slug, ver, prod, v }) => {
      const sum = state.data.version_summaries?.[`${slug}/${ver}`] || { percent_done: 0, evaluated: 0, total: 59 };
      const vulnCount = Object.keys(v.vulnerabilities || {}).length;
      const artCount = (v.artifacts || []).length;
      return `
        <div class="card">
          <div class="panel-head">
            <div>
              <strong>${esc(prod.name)}</strong> <code>${esc(slug)}@${esc(ver)}</code>
              <span class="badge">${esc(prod.type)}</span>
              <span class="badge">${esc(prod.category)}</span>
            </div>
            <div class="row">
              <button type="button" class="secondary" data-dl="products/${esc(slug)}/versions/${esc(ver)}/vex.json" data-fn="${esc(slug)}-${esc(ver)}.openvex.json">OpenVEX</button>
              <button type="button" class="secondary" data-dl="products/${esc(slug)}/versions/${esc(ver)}/dossier.zip" data-fn="dossier-${esc(slug)}-${esc(ver)}-draft.zip">Draft Dossier ZIP</button>
              <button type="button" data-dl="products/${esc(slug)}/versions/${esc(ver)}/dossier.zip?final=true" data-fn="dossier-${esc(slug)}-${esc(ver)}-final.zip">Final Dossier ZIP</button>
            </div>
          </div>
          <div class="muted">
            Released: ${esc(v.release_date || '-')} | Support until: ${esc(v.support_end_date || 'unset')} |
            Artifacts: ${artCount} | SBOMs: ${(v.sbom_files || []).length} | Vulns: ${vulnCount} |
            Checklist: ${sum.percent_done}% (${sum.evaluated}/${sum.total})
          </div>
        </div>
      `;
    }).join('');
    el.querySelectorAll('[data-dl]').forEach((b) => {
      b.addEventListener('click', () => downloadBlob(b.dataset.dl, b.dataset.fn));
    });
  }

  function renderChecklists() {
    const sel = document.getElementById('checklist-scope');
    const prev = sel.value;
    const opts = [{ val: 'org', label: 'Organization (Manufacturer, 16 reqs)' }];
    for (const { slug, ver } of versionKeys()) {
      opts.push({ val: `${slug}/${ver}`, label: `Product ${slug} @ ${ver} (59 reqs)` });
    }
    sel.innerHTML = opts.map((o) => `<option value="${esc(o.val)}">${esc(o.label)}</option>`).join('');
    if (opts.some((o) => o.val === prev)) sel.value = prev;

    const scope = sel.value || 'org';
    const pdfLink = document.getElementById('checklist-pdf-link');
    pdfLink.onclick = (e) => {
      e.preventDefault();
      if (scope === 'org') downloadBlob('reports/org.pdf', 'cra-org-compliance-assessment.pdf');
      else {
        const [slug, ver] = scope.split('/');
        downloadBlob(`products/${slug}/versions/${ver}/assessment.pdf`, `cra-assessment-${slug}-${ver}.pdf`);
      }
    };

    const cats = scope === 'org'
      ? state.catalogs.filter((c) => c.scope === 'org')
      : state.catalogs.filter((c) => c.scope === 'version');
    const responses = scope === 'org'
      ? (state.data.org_assessments || {})
      : ((state.data.products?.[scope.split('/')[0]]?.versions?.[scope.split('/')[1]]?.assessments) || {});
    const sum = scope === 'org' ? state.data.org_summary : state.data.version_summaries?.[scope];
    document.getElementById('checklist-summary').textContent = sum
      ? `Progress: ${sum.percent_done}% (${sum.evaluated}/${sum.total} evaluated; ${sum.compliant} compliant, ${sum.partial} partial, ${sum.not_compliant} non-compliant)`
      : '';

    const body = document.getElementById('checklist-body');
    body.innerHTML = cats.map((cat) => `
      <div class="card">
        <h2>${esc(cat.title)}</h2>
        ${cat.areas.map((area) => `
          <h3>${esc(area.name)}</h3>
          ${area.requirements.map((req) => {
            const cur = responses[req.id] || { status: 'not_evaluated', notes: '' };
            return `
              <div class="req-row" data-req="${esc(req.id)}">
                <div>
                  <strong>${esc(req.id)}</strong> <span class="badge">${esc(req.cra_reference)}</span>
                  <div>${esc(req.requirement)}</div>
                  <input class="req-notes" placeholder="Evidence notes..." value="${esc(cur.notes || '')}">
                </div>
                <div class="stack">
                  <select class="req-status">
                    ${['not_evaluated', 'in_evaluation', 'compliant', 'partial', 'not_compliant', 'not_applicable']
                      .map((st) => `<option value="${st}" ${cur.status === st ? 'selected' : ''}>${st}</option>`).join('')}
                  </select>
                  <button type="button" class="secondary req-save">Save</button>
                </div>
              </div>
            `;
          }).join('')}
        `).join('')}
      </div>
    `).join('');

    body.querySelectorAll('.req-save').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const row = btn.closest('.req-row');
        const reqId = row.dataset.req;
        const status = row.querySelector('.req-status').value;
        const notes = row.querySelector('.req-notes').value;
        const endpoint = scope === 'org'
          ? `assessments/org/${encodeURIComponent(reqId)}`
          : `products/${encodeURIComponent(scope.split('/')[0])}/versions/${encodeURIComponent(scope.split('/')[1])}/assessments/${encodeURIComponent(reqId)}`;
        const res = await api(endpoint, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ status, notes }),
        });
        if (res.ok) {
          toast(`Saved ${reqId}`);
          await loadAll();
        }
      });
    });
  }

  function renderDoc() {
    const sel = document.getElementById('doc-version-select');
    const prev = sel.value;
    const items = versionKeys();
    sel.innerHTML = items.map(({ slug, ver }) => `<option value="${esc(slug)}/${esc(ver)}">${esc(slug)} @ ${esc(ver)}</option>`).join('');
    if (items.some(({ slug, ver }) => `${slug}/${ver}` === prev)) sel.value = prev;
    const curVal = sel.value;
    const form = document.getElementById('doc-form');
    if (!curVal) return;
    const [slug, ver] = curVal.split('/');
    const prod = state.data.products[slug];
    const v = prod.versions[ver];
    const d = v.doc || {};
    form.reference_number.value = d.reference_number || '';
    form.model_type_number.value = d.model_type_number || '';
    form.unique_identification.value = d.unique_identification || '';
    form.full_doc_url.value = d.full_doc_url || '';
    form.object_description.value = d.object_description || prod.description || '';
    form.product_image_ref.value = d.product_image_ref || '';
    form.harmonisation_legislation.value = (d.harmonisation_legislation || ['Regulation (EU) 2024/2847 (Cyber Resilience Act)']).join('\n');
    form.standards_and_specs.value = (d.standards_and_specs || []).join('\n');
    form.notified_body_name.value = d.notified_body_name || '';
    form.notified_body_number.value = d.notified_body_number || '';
    form.conformity_module.value = d.conformity_module || '';
    form.certificate_id.value = d.certificate_id || '';
    form.place_of_issue.value = d.place_of_issue || '';
    form.date_of_issue.value = d.date_of_issue || '';
    form.signatory_name.value = d.signatory_name || '';
    form.signatory_function.value = d.signatory_function || '';
    form.additional_info.value = d.additional_info || '';
  }

  function renderIncidents() {
    const el = document.getElementById('incidents-list');
    const incs = state.data?.incidents || [];
    if (!incs.length) {
      el.innerHTML = '<div class="card muted">No Article 14 KEV or actively exploited incidents recorded.</div>';
      return;
    }
    el.innerHTML = incs.map((inc) => `
      <div class="card">
        <div class="panel-head">
          <div>
            <strong>${esc(inc.cve)}</strong> in <code>${esc(inc.product)}@${esc(inc.version)}</code>
            <span class="badge err">${esc(inc.status)}</span>
          </div>
          <div class="row">
            <button type="button" class="secondary" data-dl="incidents/${esc(inc.id)}/srp.md" data-fn="enisa-srp-${esc(inc.id)}.md">SRP Markdown</button>
            <button type="button" class="secondary" data-dl="incidents/${esc(inc.id)}/srp.json" data-fn="enisa-srp-${esc(inc.id)}.json">SRP JSON</button>
            <button type="button" data-dl="incidents/${esc(inc.id)}/srp.pdf" data-fn="enisa-srp-${esc(inc.id)}.pdf">SRP PDF</button>
          </div>
        </div>
        <div class="muted">
          24h Early Warning: <code>${esc(inc.early_warning_24h)}</code> |
          72h Notification: <code>${esc(inc.notification_72h)}</code> |
          14d Final Report: <code>${esc(inc.final_report_14d)}</code>
        </div>
        <p>${esc(inc.summary)}</p>
      </div>
    `).join('');
    el.querySelectorAll('[data-dl]').forEach((b) => {
      b.addEventListener('click', () => downloadBlob(b.dataset.dl, b.dataset.fn));
    });
  }

  function renderOrg() {
    const o = state.data?.org || {};
    const form = document.getElementById('org-form');
    form.name.value = o.name || '';
    form.slug.value = o.slug || '';
    form.postal_address.value = o.postal_address || '';
    form.contact_email.value = o.contact_email || '';
    form.coordinating_csirt.value = o.coordinating_csirt || '';
    form.authorized_rep_name.value = o.authorized_rep_name || '';
    form.authorized_rep_address.value = o.authorized_rep_address || '';
    form.full_doc_base_url.value = o.full_doc_base_url || '';
  }

  function renderAll() {
    renderLinks();
    renderProducts();
    renderChecklists();
    renderDoc();
    renderIncidents();
    renderOrg();
  }

  document.getElementById('nav-tabs').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-tab]');
    if (!btn) return;
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t === btn));
    document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('hidden', p.id !== 'tab-' + btn.dataset.tab));
  });

  document.getElementById('checklist-scope').addEventListener('change', renderChecklists);
  document.getElementById('doc-version-select').addEventListener('change', renderDoc);
  document.getElementById('btn-refresh').addEventListener('click', loadAll);
  document.getElementById('token-save').addEventListener('click', () => {
    state.token = document.getElementById('token-input').value.trim();
    sessionStorage.setItem('crakit_triage_token', state.token);
    loadAll().catch((e) => toast(e.message));
  });

  document.getElementById('org-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const payload = Object.fromEntries(fd.entries());
    payload.role = 'MANUFACTURER';
    const res = await api('org', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      toast('Saved organization profile');
      await loadAll();
    }
  });

  document.getElementById('doc-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const curVal = document.getElementById('doc-version-select').value;
    if (!curVal) return;
    const [slug, ver] = curVal.split('/');
    const fd = new FormData(e.target);
    const lines = (v) => String(v || '').split('\n').map((s) => s.trim()).filter(Boolean);
    const payload = {
      reference_number: fd.get('reference_number'),
      model_type_number: fd.get('model_type_number'),
      unique_identification: fd.get('unique_identification'),
      full_doc_url: fd.get('full_doc_url'),
      object_description: fd.get('object_description'),
      product_image_ref: fd.get('product_image_ref'),
      harmonisation_legislation: lines(fd.get('harmonisation_legislation')),
      standards_and_specs: lines(fd.get('standards_and_specs')),
      notified_body_name: fd.get('notified_body_name'),
      notified_body_number: fd.get('notified_body_number'),
      conformity_module: fd.get('conformity_module'),
      certificate_id: fd.get('certificate_id'),
      place_of_issue: fd.get('place_of_issue'),
      date_of_issue: fd.get('date_of_issue'),
      signatory_name: fd.get('signatory_name'),
      signatory_function: fd.get('signatory_function'),
      additional_info: fd.get('additional_info'),
    };
    const res = await api(`products/${encodeURIComponent(slug)}/versions/${encodeURIComponent(ver)}/doc`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      const out = await res.json();
      const allIssues = [...(out.full_issues || []), ...(out.simplified_issues || [])];
      const box = document.getElementById('doc-issues');
      if (allIssues.length) {
        box.innerHTML = '<strong>Remaining statutory gaps before final issue:</strong><ul>' +
          allIssues.map((i) => `<li><code>${esc(i.clause)}</code> (${esc(i.field)}): ${esc(i.message)}</li>`).join('') + '</ul>';
        box.classList.remove('hidden');
      } else {
        box.classList.add('hidden');
      }
      toast('Saved DoC metadata');
      await loadAll();
    }
  });

  function currentDocTarget() {
    const val = document.getElementById('doc-version-select').value;
    if (!val) return null;
    const [slug, ver] = val.split('/');
    return { slug, ver };
  }
  document.getElementById('btn-doc-draft').addEventListener('click', () => {
    const t = currentDocTarget();
    if (t) downloadBlob(`products/${t.slug}/versions/${t.ver}/doc/full.pdf`, `EU-DoC-${t.slug}-${t.ver}-draft.pdf`);
  });
  document.getElementById('btn-doc-final').addEventListener('click', () => {
    const t = currentDocTarget();
    if (t) downloadBlob(`products/${t.slug}/versions/${t.ver}/doc/full.pdf?final=true`, `EU-DoC-${t.slug}-${t.ver}-final.pdf`);
  });
  document.getElementById('btn-doc-simple').addEventListener('click', () => {
    const t = currentDocTarget();
    if (t) downloadBlob(`products/${t.slug}/versions/${t.ver}/doc/simplified.pdf`, `Simplified-DoC-${t.slug}-${t.ver}.pdf`);
  });

  loadAll().catch(() => {});
})();
