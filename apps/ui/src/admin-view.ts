import {
  buildMcpClientConfig,
  McpAdminApi,
  McpAdminApiError,
  type CreatedMcpKey,
  type McpAdminOverview,
  type McpConnectionStatus,
  type McpKeyStatus,
  type McpPlanId,
} from './admin-api.ts';
import { escapeHtml } from './openui-catalog.ts';
import { renderPatchCatSvg } from './patchcat-mascot.ts';

const PLAN_LABELS: Record<McpPlanId, string> = {
  team: 'Time',
  business: 'Empresa',
  enterprise: 'Enterprise',
};

const KEY_STATUS_LABELS: Record<McpKeyStatus, string> = {
  active: 'Ativa',
  expired: 'Expirada',
  revoked: 'Revogada',
  connection_suspended: 'Conexão suspensa',
};

function formatDate(value: string | null): string {
  if (!value) return 'Nunca';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Data inválida';
  return new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(date);
}

function statusBadge(status: string, label: string): string {
  return `<span class="admin-status admin-status--${escapeHtml(status)}"><span aria-hidden="true"></span>${escapeHtml(label)}</span>`;
}

function readTheme(): 'dark' | 'light' {
  try {
    return sessionStorage.getItem('scriptkitty.theme') === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

function saveTheme(theme: string): void {
  try {
    sessionStorage.setItem('scriptkitty.theme', theme);
  } catch {
    // Theme persistence is optional.
  }
}

const BILLING_LABEL = { TRIAL: 'Em teste', ACTIVE: 'Em dia', OVERDUE: 'Em atraso', SUSPENDED: 'Suspensa por atraso', CANCELLED: 'Cancelada' } as const;

export function mountMcpAdmin(root: Element, api = new McpAdminApi('')): { unmount: () => void } {
  let authenticated = false;
  let busy = false;
  let overview: McpAdminOverview | null = null;
  let errorMessage = '';
  let noticeMessage = '';
  let created: CreatedMcpKey | null = null;
  let currentTheme = readTheme();
  let focusBeforeModal: Element | null = null;

  root.innerHTML = `
    <a class="skip-link" href="#admin-main">Ir para o conteúdo</a>
    <header class="admin-topbar">
      <a class="brand-mark" href="/admin/" aria-label="ScriptKitty Live Administração">
        <span class="brand-symbol-wrap">${renderPatchCatSvg('idle', { size: 30, label: 'PatchCat' })}</span>
        <span class="brand-name">ScriptKitty Live</span>
        <span class="brand-agent-tag">/ Administração</span>
      </a>
      <div class="admin-topbar-actions">
        <span class="admin-lab-badge" id="admin-mode-badge">Merge e deploy bloqueados</span>
        <a class="admin-button admin-button--ghost" href="/console/">Abrir console</a>
        <button class="admin-button admin-button--ghost" id="admin-theme" type="button">Tema claro</button>
        <button class="admin-button admin-button--ghost" id="admin-logout" type="button" hidden>Encerrar sessão</button>
      </div>
    </header>
    <main class="admin-main" id="admin-main">
      <section class="admin-login" id="admin-login-view" aria-labelledby="admin-login-title">
        <div class="admin-login-copy">
          <p class="admin-eyebrow">CONTROLE DE ACESSO REMOTO</p>
          <h1 id="admin-login-title">Conexões MCP dos clientes, sem execução local.</h1>
          <p>Emita credenciais com prazo definido, acompanhe o uso e revogue acessos. Cada cliente recebe somente a URL e a própria chave.</p>
          <ul class="admin-assurance-list">
            <li>Chave completa exibida uma única vez</li>
            <li>Cliente e plano verificados a cada chamada</li>
            <li>Expiração, revogação e suspensão com falha fechada</li>
          </ul>
        </div>
        <form class="admin-login-form" id="admin-login-form">
          <div>
            <p class="admin-form-kicker">Área restrita</p>
            <h2>Entrar na administração</h2>
            <p>Use o token administrativo configurado no Coolify. Ele não funciona como chave MCP.</p>
          </div>
          <label class="admin-field" for="admin-token">
            <span>Token administrativo</span>
            <input id="admin-token" name="token" type="password" minlength="32" autocomplete="off" spellcheck="false" required placeholder="Cole o token com pelo menos 32 caracteres" />
          </label>
          <button class="admin-button admin-button--primary admin-button--full" id="admin-login-submit" type="submit">Acessar painel</button>
          <p class="admin-form-help">A credencial fica apenas na memória desta aba e é descartada ao encerrar a sessão.</p>
        </form>
      </section>

      <section id="admin-dashboard" class="admin-dashboard" aria-labelledby="admin-title" hidden>
        <div class="admin-heading-row">
          <div>
            <p class="admin-eyebrow">SCRIPTKITTY LIVE · ACESSO REMOTO</p>
            <h1 id="admin-title">Conexões e chaves MCP</h1>
            <p>Gerencie quem pode conectar, por quanto tempo e com quais limites de plano.</p>
          </div>
          <button class="admin-button admin-button--ghost" id="admin-refresh" type="button">Atualizar dados</button>
        </div>
        <div class="admin-boundary" role="note" id="admin-mode-note">
          <strong>Ambiente LAB.</strong> O acesso remoto usa dados sintéticos e ferramentas autorizadas. Merge, deploy e execução externa permanecem bloqueados.
        </div>
        <dl class="admin-stats" aria-label="Resumo do acesso">
          <div><dt>Conexões</dt><dd id="stat-connections">0</dd><span id="stat-connections-detail">nenhum cliente</span></div>
          <div><dt>Chaves ativas</dt><dd id="stat-active-keys">0</dd><span id="stat-keys-detail">nenhuma credencial</span></div>
          <div><dt>Expiram em 7 dias</dt><dd id="stat-expiring">0</dd><span>renove antes do prazo</span></div>
          <div><dt>Endpoint MCP</dt><dd class="admin-stat-endpoint">/mcp</dd><span>Streamable HTTP</span></div>
        </dl>

        <div class="admin-work-grid">
          <section class="admin-panel" aria-labelledby="connections-title">
            <div class="admin-panel-heading">
              <div><p class="admin-section-index">01</p><h2 id="connections-title">Conexões dos clientes</h2></div>
              <span class="admin-panel-caption">cada cliente isolado</span>
            </div>
            <div class="admin-table-wrap">
              <table class="admin-table">
                <thead><tr><th>Cliente</th><th>Plano</th><th>Status</th><th>Chaves</th><th><span class="sr-only">Ações</span></th></tr></thead>
                <tbody id="admin-connections-body"></tbody>
              </table>
            </div>
          </section>

          <section class="admin-panel admin-panel--form" aria-labelledby="new-connection-title">
            <div class="admin-panel-heading"><div><p class="admin-section-index">NOVA CONEXÃO</p><h2 id="new-connection-title">Cadastrar cliente</h2></div></div>
            <form id="admin-connection-form" class="admin-form">
              <label class="admin-field"><span>Nome do cliente</span><input name="name" required minlength="2" maxlength="80" autocomplete="organization" placeholder="Ex.: Acme Pagamentos" /></label>
              <label class="admin-field"><span>Identificador do cliente</span><input name="tenantId" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}" maxlength="64" autocapitalize="off" spellcheck="false" placeholder="Ex.: acme-payments" /><small>Único, sem espaços. Não pode ser alterado depois.</small></label>
              <label class="admin-field"><span>Plano</span><select name="planId"><option value="team">Time</option><option value="business">Empresa</option><option value="enterprise">Enterprise</option></select></label>
              <button class="admin-button admin-button--secondary admin-button--full" type="submit">Criar conexão</button>
            </form>
          </section>
        </div>

        <div class="admin-work-grid admin-work-grid--keys">
          <section class="admin-panel" aria-labelledby="keys-title">
            <div class="admin-panel-heading">
              <div><p class="admin-section-index">02</p><h2 id="keys-title">Chaves de acesso</h2></div>
              <span class="admin-panel-caption">somente prefixos são armazenados para consulta</span>
            </div>
            <div class="admin-table-wrap">
              <table class="admin-table admin-table--keys">
                <thead><tr><th>Chave</th><th>Cliente</th><th>Expiração</th><th>Status</th><th>Último uso</th><th><span class="sr-only">Ações</span></th></tr></thead>
                <tbody id="admin-keys-body"></tbody>
              </table>
            </div>
          </section>

          <section class="admin-panel admin-panel--form" aria-labelledby="new-key-title">
            <div class="admin-panel-heading"><div><p class="admin-section-index">NOVA CHAVE</p><h2 id="new-key-title">Emitir acesso temporário</h2></div></div>
            <form id="admin-key-form" class="admin-form">
              <label class="admin-field"><span>Conexão</span><select name="connectionId" id="admin-key-connection" required></select></label>
              <label class="admin-field"><span>Nome da chave</span><input name="name" required minlength="2" maxlength="80" placeholder="Ex.: Claude do time financeiro" /></label>
              <label class="admin-field"><span>Duração</span><select name="durationMinutes"><option value="60">1 hora</option><option value="1440" selected>24 horas</option><option value="10080">7 dias</option><option value="43200">30 dias</option><option value="129600">90 dias</option><option value="525600">1 ano</option></select><small>A contagem começa no servidor quando a chave é criada.</small></label>
              <fieldset class="admin-field admin-scopes"><legend>Permissões</legend>
                <label class="admin-check"><input type="checkbox" name="scopes" value="security:status" checked /><span>Ver status</span></label>
                <label class="admin-check"><input type="checkbox" name="scopes" value="security:read" checked /><span>Ler análises e evidências</span></label>
                <label class="admin-check"><input type="checkbox" name="scopes" value="security:analyze" checked /><span>Rodar análises</span></label>
                <label class="admin-check"><input type="checkbox" name="scopes" value="security:judge" /><span>Pedir avaliação consultiva (envia um resumo sem segredos ao provedor de IA, se configurado)</span></label>
                <label class="admin-check"><input type="checkbox" name="scopes" value="security:remediate" /><span>Gerar proposta de correção e pedir entregas no Linear e no Slack (cada entrega espera a aprovação do cliente)</span></label>
                <small>Marque só o que este cliente de IA precisa.</small>
              </fieldset>
              <button class="admin-button admin-button--primary admin-button--full" id="admin-create-key" type="submit">Gerar chave temporária</button>
            </form>
          </section>
        </div>

        <div class="admin-work-grid admin-work-grid--keys" id="admin-deliveries" hidden>
          <section class="admin-panel" aria-labelledby="deliveries-title">
            <div class="admin-panel-heading">
              <div><p class="admin-section-index">03</p><h2 id="deliveries-title">Entregas com aprovação</h2></div>
              <span class="admin-panel-caption">nada é enviado sem a pessoa aprovadora decidir pelo link do e-mail</span>
            </div>
            <div class="admin-table-wrap">
              <table class="admin-table admin-table--integrations">
                <thead><tr><th>Cliente</th><th>Aprovador</th><th>Linear</th><th>Slack</th><th><span class="sr-only">Ações</span></th></tr></thead>
                <tbody id="admin-integrations-body"></tbody>
              </table>
            </div>
          </section>

          <section class="admin-panel admin-panel--form" aria-labelledby="new-integration-title">
            <div class="admin-panel-heading"><div><p class="admin-section-index">DESTINOS</p><h2 id="new-integration-title">Configurar entregas</h2></div></div>
            <form id="admin-integrations-form" class="admin-form" autocomplete="off">
              <label class="admin-field"><span>Conexão</span><select name="connectionId" id="admin-integrations-connection" required></select></label>
              <label class="admin-field"><span>E-mail de quem aprova</span><input name="approverEmail" type="email" required maxlength="254" placeholder="Ex.: seguranca@acme.com" /><small>Uma pessoa do cliente. Ela recebe o link de aprovação de cada entrega.</small></label>
              <label class="admin-field"><span>Chave de API do Linear</span><input name="linearApiKey" type="password" maxlength="300" autocomplete="off" spellcheck="false" /></label>
              <label class="admin-field"><span>ID do time no Linear</span><input name="linearTeamId" class="mono" maxlength="36" autocapitalize="off" spellcheck="false" placeholder="UUID do time" /></label>
              <label class="admin-field"><span>Token de bot do Slack</span><input name="slackBotToken" type="password" maxlength="300" autocomplete="off" spellcheck="false" /></label>
              <label class="admin-field"><span>ID do canal no Slack</span><input name="slackChannelId" class="mono" maxlength="21" autocapitalize="off" spellcheck="false" placeholder="Ex.: C0123ABCDEF" /><small>Preencha o Linear, o Slack ou os dois. Salvar substitui o que estava cadastrado; as credenciais ficam cifradas e não são exibidas de novo.</small></label>
              <button class="admin-button admin-button--secondary admin-button--full" id="admin-save-integrations" type="submit">Salvar destinos</button>
            </form>
          </section>
        </div>

        <div class="admin-work-grid admin-work-grid--keys" id="admin-customer-area" hidden>
          <section class="admin-panel" aria-labelledby="customer-area-title">
            <div class="admin-panel-heading">
              <div><p class="admin-section-index">04</p><h2 id="customer-area-title">Área do cliente</h2></div>
              <span class="admin-panel-caption">quem entra em /conta para ver o consumo, criar chaves e configurar o Linear e o Slack</span>
            </div>
            <div class="admin-table-wrap">
              <table class="admin-table admin-table--integrations">
                <thead><tr><th>Cliente</th><th>E-mail com acesso</th><th>Assinatura</th><th><span class="sr-only">Ações</span></th></tr></thead>
                <tbody id="admin-members-body"></tbody>
              </table>
            </div>
          </section>

          <section class="admin-panel admin-panel--form" aria-labelledby="new-member-title">
            <div class="admin-panel-heading"><div><p class="admin-section-index">ACESSO</p><h2 id="new-member-title">Dar acesso a uma pessoa</h2></div></div>
            <form id="admin-member-form" class="admin-form">
              <label class="admin-field"><span>Conexão</span><select name="connectionId" id="admin-member-connection" required></select></label>
              <label class="admin-field"><span>E-mail da pessoa</span><input name="email" type="email" required maxlength="254" placeholder="Ex.: ana@acme.com" /><small>Ela entra por um link enviado a este e-mail, sem senha. Cada e-mail acessa a área de um só cliente.</small></label>
              <button class="admin-button admin-button--secondary admin-button--full" id="admin-add-member" type="submit">Dar acesso</button>
            </form>
          </section>
        </div>
      </section>
    </main>
    <div class="admin-message-region" aria-live="polite" aria-atomic="true">
      <div class="admin-alert admin-alert--error" id="admin-error" role="alert" hidden></div>
      <div class="admin-alert admin-alert--success" id="admin-notice" role="status" hidden></div>
    </div>
    <div id="admin-modal-mount"></div>
  `;

  const get = <T extends Element = HTMLElement>(selector: string): T | null => root.querySelector<T>(selector);
  const loginView = get('#admin-login-view');
  const dashboard = get('#admin-dashboard');
  const loginForm = get<HTMLFormElement>('#admin-login-form');
  const connectionForm = get<HTMLFormElement>('#admin-connection-form');
  const keyForm = get<HTMLFormElement>('#admin-key-form');
  const integrationsForm = get<HTMLFormElement>('#admin-integrations-form');
  const memberForm = get<HTMLFormElement>('#admin-member-form');

  function setBusy(next: boolean): void {
    busy = next;
    root.querySelectorAll('button[type="submit"], #admin-refresh').forEach((button) => {
      (button as HTMLButtonElement).disabled = next;
    });
    const loginButton = get<HTMLButtonElement>('#admin-login-submit');
    if (loginButton) loginButton.textContent = next && !authenticated ? 'Verificando…' : 'Acessar painel';
  }

  function renderMessages(): void {
    const error = get('#admin-error');
    const notice = get('#admin-notice');
    if (error) {
      error.hidden = !errorMessage;
      error.textContent = errorMessage;
    }
    if (notice) {
      notice.hidden = !noticeMessage;
      notice.textContent = noticeMessage;
    }
  }

  function renderModal(): void {
    const mount = get('#admin-modal-mount');
    if (!mount) return;
    if (!created) {
      mount.innerHTML = '';
      return;
    }
    const endpoint = `${window.location.origin}${created.mcpPath}`;
    const clientConfig = buildMcpClientConfig(endpoint, created.token);
    mount.innerHTML = `
      <div class="admin-modal-backdrop" id="admin-modal-backdrop">
        <section class="admin-modal" role="dialog" aria-modal="true" aria-labelledby="created-key-title" aria-describedby="created-key-warning">
          <div class="admin-modal-heading">
            <div><p class="admin-eyebrow">CHAVE CRIADA</p><h2 id="created-key-title">Copie a credencial agora</h2></div>
            <button class="admin-icon-button" id="admin-close-modal" type="button" aria-label="Fechar">×</button>
          </div>
          <p class="admin-modal-warning" id="created-key-warning"><strong>Ela não será exibida novamente.</strong> Envie ao cliente por um canal seguro; não compartilhe o token administrativo.</p>
          <dl class="admin-created-meta">
            <div><dt>Chave</dt><dd>${escapeHtml(created.key.name)}</dd></div>
            <div><dt>Expira em</dt><dd>${escapeHtml(formatDate(created.key.expiresAt))}</dd></div>
            <div><dt>Endpoint</dt><dd class="mono">${escapeHtml(endpoint)}</dd></div>
          </dl>
          <label class="admin-field"><span>Chave MCP</span><span class="admin-copy-row"><input id="admin-created-token" class="mono" readonly value="${escapeHtml(created.token)}" /><button class="admin-button admin-button--secondary" id="admin-copy-token" type="button">Copiar chave</button></span></label>
          <label class="admin-field"><span>Configuração para o cliente MCP</span><textarea id="admin-created-config" class="mono" readonly rows="11" spellcheck="false">${escapeHtml(clientConfig)}</textarea></label>
          <div class="admin-modal-actions">
            <button class="admin-button admin-button--primary" id="admin-copy-config" type="button">Copiar configuração</button>
            <button class="admin-button admin-button--ghost" id="admin-finish-modal" type="button">Concluir e descartar</button>
          </div>
        </section>
      </div>`;
    get<HTMLButtonElement>('#admin-close-modal')?.focus();
  }

  function renderOverview(): void {
    if (!overview) return;
    const now = Date.now();
    const activeConnections = overview.connections.filter((item) => item.status === 'active').length;
    const activeKeys = overview.keys.filter((item) => item.status === 'active');
    const expiring = activeKeys.filter((item) => {
      const remaining = Date.parse(item.expiresAt) - now;
      return remaining >= 0 && remaining <= 7 * 24 * 60 * 60 * 1000;
    }).length;
    get('#stat-connections')!.textContent = String(overview.connections.length);
    get('#stat-connections-detail')!.textContent = `${activeConnections} ativa${activeConnections === 1 ? '' : 's'}`;
    get('#stat-active-keys')!.textContent = String(activeKeys.length);
    get('#stat-keys-detail')!.textContent = `${overview.keys.length} emitida${overview.keys.length === 1 ? '' : 's'} no total`;
    get('#stat-expiring')!.textContent = String(expiring);

    const connectionsBody = get('#admin-connections-body');
    if (connectionsBody) {
      connectionsBody.innerHTML = overview.connections.length === 0
        ? '<tr><td colspan="5" class="admin-empty">Nenhuma conexão criada. Cadastre o primeiro cliente no formulário ao lado.</td></tr>'
        : overview.connections.map((connection) => `
          <tr>
            <td><strong>${escapeHtml(connection.name)}</strong><span class="admin-cell-sub mono">${escapeHtml(connection.tenantId)}</span></td>
            <td>${escapeHtml(PLAN_LABELS[connection.planId])}</td>
            <td>${statusBadge(connection.status, connection.status === 'active' ? 'Ativa' : 'Suspensa')}</td>
            <td>${connection.keyCount}</td>
            <td class="admin-table-action"><button class="admin-button admin-button--small admin-button--ghost" type="button" data-connection-action="${connection.status === 'active' ? 'suspend' : 'activate'}" data-connection-id="${connection.id}">${connection.status === 'active' ? 'Suspender' : 'Reativar'}</button></td>
          </tr>`).join('');
    }

    const names = new Map(overview.connections.map((item) => [item.id, item.name]));
    const keysBody = get('#admin-keys-body');
    if (keysBody) {
      keysBody.innerHTML = overview.keys.length === 0
        ? '<tr><td colspan="6" class="admin-empty">Nenhuma chave emitida. Selecione uma conexão ativa e defina a duração.</td></tr>'
        : overview.keys.map((key) => `
          <tr>
            <td><strong>${escapeHtml(key.name)}</strong><span class="admin-cell-sub mono">${escapeHtml(key.prefix)}</span></td>
            <td>${escapeHtml(names.get(key.connectionId) ?? 'Conexão removida')}</td>
            <td>${escapeHtml(formatDate(key.expiresAt))}</td>
            <td>${statusBadge(key.status, KEY_STATUS_LABELS[key.status])}</td>
            <td>${escapeHtml(formatDate(key.lastUsedAt))}</td>
            <td class="admin-table-action">${key.status === 'revoked' || key.status === 'expired' ? '<span class="admin-cell-sub">Sem ações</span>' : `<button class="admin-button admin-button--small admin-button--danger" type="button" data-revoke-key="${key.id}">Revogar</button>`}</td>
          </tr>`).join('');
    }

    const select = get<HTMLSelectElement>('#admin-key-connection');
    if (select) {
      const previous = select.value;
      const active = overview.connections.filter((item) => item.status === 'active');
      select.innerHTML = active.length === 0
        ? '<option value="">Nenhuma conexão ativa</option>'
        : active.map((item) => `<option value="${item.id}">${escapeHtml(item.name)} · ${escapeHtml(item.tenantId)}</option>`).join('');
      if (active.some((item) => item.id === previous)) select.value = previous;
      select.disabled = active.length === 0;
      const createButton = get<HTMLButtonElement>('#admin-create-key');
      if (createButton) createButton.disabled = active.length === 0 || busy;
    }

    const production = overview.serviceMode === 'PRODUCTION';
    const modeBadge = get('#admin-mode-badge');
    if (modeBadge) modeBadge.textContent = production ? 'Produção · merge e deploy bloqueados' : 'LAB · dados sintéticos';
    const modeNote = get('#admin-mode-note');
    if (modeNote) {
      modeNote.innerHTML = production
        ? '<strong>Modo de serviço.</strong> Cada chave acessa só as análises do próprio cliente, feitas sobre o mapa de acessos que ele envia. O servidor não se conecta aos sistemas do cliente. Merge e deploy permanecem bloqueados.'
        : '<strong>Ambiente LAB.</strong> O acesso remoto usa dados sintéticos e ferramentas autorizadas. Merge, deploy e execução externa permanecem bloqueados.';
    }

    const deliveriesSection = get('#admin-deliveries');
    if (deliveriesSection) deliveriesSection.hidden = overview.deliveriesEnabled !== true;
    const integrationsBody = get('#admin-integrations-body');
    if (integrationsBody && overview.deliveriesEnabled === true) {
      const configured = overview.connections.filter((item) => item.integrations);
      integrationsBody.innerHTML = configured.length === 0
        ? '<tr><td colspan="5" class="admin-empty">Nenhum cliente com destinos cadastrados. Use o formulário ao lado.</td></tr>'
        : configured.map((connection) => {
          const integrations = connection.integrations!;
          return `
          <tr>
            <td><strong>${escapeHtml(connection.name)}</strong><span class="admin-cell-sub mono">${escapeHtml(connection.tenantId)}</span></td>
            <td>${escapeHtml(integrations.approverEmail)}</td>
            <td>${integrations.linear.configured ? `<span class="admin-cell-sub mono">${escapeHtml(integrations.linear.teamId ?? '')}</span>` : '<span class="admin-cell-sub">Não configurado</span>'}</td>
            <td>${integrations.slack.configured ? `<span class="admin-cell-sub mono">${escapeHtml(integrations.slack.channelId ?? '')}</span>` : '<span class="admin-cell-sub">Não configurado</span>'}</td>
            <td class="admin-table-action"><button class="admin-button admin-button--small admin-button--danger" type="button" data-remove-integrations="${connection.id}">Remover</button></td>
          </tr>`;
        }).join('');
    }
    const customerArea = get('#admin-customer-area');
    if (customerArea) customerArea.hidden = overview.customerAreaEnabled !== true;
    const membersBody = get('#admin-members-body');
    if (membersBody && overview.customerAreaEnabled === true) {
      const rows = overview.connections.flatMap((connection) => (connection.members ?? []).map((email) => `
          <tr>
            <td><strong>${escapeHtml(connection.name)}</strong><span class="admin-cell-sub mono">${escapeHtml(connection.tenantId)}</span></td>
            <td>${escapeHtml(email)}</td>
            <td>${connection.billing ? escapeHtml(BILLING_LABEL[connection.billing.status] + (connection.billing.environment === 'sandbox' ? ' (teste)' : '')) : 'Sem assinatura pelo site'}</td>
            <td class="admin-table-action"><button class="admin-button admin-button--small admin-button--danger" type="button" data-remove-member="${connection.id}" data-member-email="${escapeHtml(email)}">Remover</button></td>
          </tr>`));
      membersBody.innerHTML = rows.length === 0
        ? '<tr><td colspan="4" class="admin-empty">Ninguém tem acesso à área do cliente ainda. Use o formulário ao lado.</td></tr>'
        : rows.join('');
    }
    const memberSelect = get<HTMLSelectElement>('#admin-member-connection');
    if (memberSelect) {
      const previous = memberSelect.value;
      memberSelect.innerHTML = overview.connections.length === 0
        ? '<option value="">Nenhuma conexão criada</option>'
        : overview.connections.map((item) => `<option value="${item.id}">${escapeHtml(item.name)} · ${escapeHtml(item.tenantId)}</option>`).join('');
      if (overview.connections.some((item) => item.id === previous)) memberSelect.value = previous;
      memberSelect.disabled = overview.connections.length === 0;
      const addButton = get<HTMLButtonElement>('#admin-add-member');
      if (addButton) addButton.disabled = overview.connections.length === 0 || busy;
    }
    const integrationsSelect = get<HTMLSelectElement>('#admin-integrations-connection');
    if (integrationsSelect) {
      const previous = integrationsSelect.value;
      integrationsSelect.innerHTML = overview.connections.length === 0
        ? '<option value="">Nenhuma conexão criada</option>'
        : overview.connections.map((item) => `<option value="${item.id}">${escapeHtml(item.name)} · ${escapeHtml(item.tenantId)}</option>`).join('');
      if (overview.connections.some((item) => item.id === previous)) integrationsSelect.value = previous;
      integrationsSelect.disabled = overview.connections.length === 0;
      const saveButton = get<HTMLButtonElement>('#admin-save-integrations');
      if (saveButton) saveButton.disabled = overview.connections.length === 0 || busy;
    }
  }

  function render(): void {
    if (loginView) loginView.hidden = authenticated;
    if (dashboard) dashboard.hidden = !authenticated;
    const logout = get('#admin-logout');
    if (logout) logout.hidden = !authenticated;
    document.documentElement.dataset.theme = currentTheme;
    const themeButton = get('#admin-theme');
    if (themeButton) themeButton.textContent = currentTheme === 'dark' ? 'Tema claro' : 'Tema escuro';
    renderMessages();
    renderOverview();
    renderModal();
  }

  function showError(error: unknown): void {
    noticeMessage = '';
    errorMessage = error instanceof McpAdminApiError
      ? error.status === 401
        ? 'Token administrativo inválido ou sessão expirada.'
        : error.status === 503
          ? 'A administração ainda não está configurada. Defina MCP_ADMIN_TOKEN, MCP_KEY_HASH_SECRET e MCP_ACCESS_DB_PATH no serviço.'
          : error.message
      : 'Não foi possível concluir a operação. Verifique a conexão e tente novamente.';
    if (error instanceof McpAdminApiError && error.status === 401 && authenticated) {
      authenticated = false;
      overview = null;
      created = null;
      api.setToken('');
    }
    render();
  }

  async function loadOverview(authenticate = false): Promise<void> {
    setBusy(true);
    errorMessage = '';
    renderMessages();
    try {
      const result = await api.overview();
      overview = result;
      authenticated = true;
      if (authenticate) {
        const input = get<HTMLInputElement>('#admin-token');
        if (input) input.value = '';
        noticeMessage = 'Sessão administrativa iniciada.';
      } else {
        noticeMessage = 'Dados atualizados.';
      }
      render();
    } catch (error) {
      showError(error);
    } finally {
      setBusy(false);
    }
  }

  async function onLogin(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const token = get<HTMLInputElement>('#admin-token')?.value.trim() ?? '';
    if (token.length < 32) {
      errorMessage = 'Informe o token administrativo com pelo menos 32 caracteres.';
      noticeMessage = '';
      renderMessages();
      return;
    }
    api.setToken(token);
    await loadOverview(true);
  }

  async function onCreateConnection(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!connectionForm || busy) return;
    const data = new FormData(connectionForm);
    setBusy(true);
    errorMessage = '';
    noticeMessage = '';
    try {
      const connection = await api.createConnection({
        name: String(data.get('name') ?? ''),
        tenantId: String(data.get('tenantId') ?? ''),
        planId: String(data.get('planId') ?? 'team') as McpPlanId,
      });
      connectionForm.reset();
      noticeMessage = `Conexão “${connection.name}” criada. Agora você pode emitir uma chave.`;
      overview = await api.overview();
      render();
    } catch (error) {
      showError(error);
    } finally {
      setBusy(false);
    }
  }

  async function onCreateKey(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!keyForm || busy) return;
    const data = new FormData(keyForm);
    setBusy(true);
    errorMessage = '';
    noticeMessage = '';
    try {
      created = await api.createKey(String(data.get('connectionId') ?? ''), {
        name: String(data.get('name') ?? ''),
        durationMinutes: Number(data.get('durationMinutes')),
        scopes: data.getAll('scopes').map(String),
      });
      focusBeforeModal = document.activeElement;
      keyForm.reset();
      overview = await api.overview();
      noticeMessage = 'Chave criada. Copie a credencial antes de fechar a janela.';
      render();
    } catch (error) {
      created = null;
      showError(error);
    } finally {
      setBusy(false);
    }
  }

  async function onSaveIntegrations(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!integrationsForm || busy) return;
    const data = new FormData(integrationsForm);
    const text = (name: string) => String(data.get(name) ?? '').trim();
    const linear = { apiKey: text('linearApiKey'), teamId: text('linearTeamId') };
    const slack = { botToken: text('slackBotToken'), channelId: text('slackChannelId') };
    const partial = (pair: Record<string, string>) => Object.values(pair).filter(Boolean).length === 1;
    errorMessage = '';
    noticeMessage = '';
    if (partial(linear) || partial(slack)) {
      errorMessage = 'Preencha a credencial e o destino juntos: chave e time do Linear, token e canal do Slack.';
      renderMessages();
      return;
    }
    setBusy(true);
    try {
      await api.setIntegrations(text('connectionId'), {
        approverEmail: text('approverEmail'),
        ...(linear.apiKey ? { linear } : {}),
        ...(slack.botToken ? { slack } : {}),
      });
      integrationsForm.reset();
      overview = await api.overview();
      noticeMessage = 'Destinos salvos. As entregas deste cliente passam a pedir aprovação por e-mail.';
      render();
    } catch (error) {
      showError(error);
    } finally {
      setBusy(false);
    }
  }

  async function onAddMember(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!memberForm || busy) return;
    const data = new FormData(memberForm);
    setBusy(true);
    errorMessage = '';
    noticeMessage = '';
    try {
      await api.addMember(String(data.get('connectionId') ?? ''), String(data.get('email') ?? '').trim());
      memberForm.reset();
      overview = await api.overview();
      noticeMessage = 'Acesso concedido. A pessoa já pode pedir o link de entrada em /conta.';
      render();
    } catch (error) {
      showError(error);
    } finally {
      setBusy(false);
    }
  }

  function closeModal(): void {
    created = null;
    renderModal();
    if (focusBeforeModal instanceof HTMLElement) focusBeforeModal.focus();
    focusBeforeModal = null;
  }

  async function copyText(value: string, label: string): Promise<void> {
    const button = get<HTMLButtonElement>(label === 'Chave' ? '#admin-copy-token' : '#admin-copy-config');
    try {
      await navigator.clipboard.writeText(value);
      if (created && button) {
        button.textContent = 'Copiada';
      } else {
        noticeMessage = `${label} copiada para a área de transferência.`;
        errorMessage = '';
        renderMessages();
      }
    } catch {
      if (created && button) button.textContent = 'Copie manualmente';
      errorMessage = 'O navegador bloqueou a cópia. Selecione o conteúdo e copie manualmente.';
      noticeMessage = '';
      renderMessages();
    }
  }

  function onRootClick(event: Event): void {
    const target = event.target as Element | null;
    const connectionButton = target?.closest<HTMLButtonElement>('[data-connection-action]');
    if (connectionButton) {
      const id = connectionButton.dataset.connectionId;
      const action = connectionButton.dataset.connectionAction;
      if (!id || !action || busy) return;
      const status: McpConnectionStatus = action === 'suspend' ? 'suspended' : 'active';
      if (status === 'suspended' && !window.confirm('Suspender esta conexão bloqueará imediatamente todas as chaves ativas. Continuar?')) return;
      setBusy(true);
      void api.setConnectionStatus(id, status)
        .then(async () => {
          overview = await api.overview();
          noticeMessage = status === 'suspended' ? 'Conexão suspensa e chaves bloqueadas.' : 'Conexão reativada.';
          errorMessage = '';
          render();
        })
        .catch(showError)
        .finally(() => setBusy(false));
      return;
    }
    const revokeButton = target?.closest<HTMLButtonElement>('[data-revoke-key]');
    if (revokeButton) {
      const id = revokeButton.dataset.revokeKey;
      if (!id || busy || !window.confirm('Revogar esta chave é definitivo. O acesso dela será bloqueado imediatamente. Continuar?')) return;
      setBusy(true);
      void api.revokeKey(id)
        .then(async () => {
          overview = await api.overview();
          noticeMessage = 'Chave revogada com sucesso.';
          errorMessage = '';
          render();
        })
        .catch(showError)
        .finally(() => setBusy(false));
      return;
    }
    const removeMember = target?.closest<HTMLButtonElement>('[data-remove-member]');
    if (removeMember) {
      const id = removeMember.dataset.removeMember;
      const email = removeMember.dataset.memberEmail;
      if (!id || !email || busy || !window.confirm(`Remover o acesso de ${email}? As sessões abertas dessa pessoa terminam agora.`)) return;
      setBusy(true);
      void api.removeMember(id, email)
        .then(async () => {
          overview = await api.overview();
          noticeMessage = 'Acesso removido.';
          errorMessage = '';
          render();
        })
        .catch(showError)
        .finally(() => setBusy(false));
      return;
    }
    const removeIntegrations = target?.closest<HTMLButtonElement>('[data-remove-integrations]');
    if (removeIntegrations) {
      const id = removeIntegrations.dataset.removeIntegrations;
      if (!id || busy || !window.confirm('Remover os destinos apaga as credenciais do Linear e do Slack deste cliente. Entregas pendentes não poderão ser enviadas. Continuar?')) return;
      setBusy(true);
      void api.removeIntegrations(id)
        .then(async () => {
          overview = await api.overview();
          noticeMessage = 'Destinos removidos.';
          errorMessage = '';
          render();
        })
        .catch(showError)
        .finally(() => setBusy(false));
      return;
    }
    if (target?.closest('#admin-close-modal, #admin-finish-modal')) {
      closeModal();
      return;
    }
    if (target?.id === 'admin-modal-backdrop') {
      closeModal();
      return;
    }
    if (target?.closest('#admin-copy-token') && created) {
      void copyText(created.token, 'Chave');
      return;
    }
    if (target?.closest('#admin-copy-config') && created) {
      void copyText(buildMcpClientConfig(`${window.location.origin}${created.mcpPath}`, created.token), 'Configuração');
    }
  }

  function onKeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape' && created) closeModal();
    if (event.key === 'Tab' && created) {
      const modal = get('.admin-modal');
      const focusable = Array.from(modal?.querySelectorAll<HTMLElement>('button, input, textarea, [tabindex]:not([tabindex="-1"])') ?? []).filter((item) => !item.hasAttribute('disabled'));
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last?.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first?.focus();
      }
    }
  }

  loginForm?.addEventListener('submit', onLogin);
  connectionForm?.addEventListener('submit', onCreateConnection);
  keyForm?.addEventListener('submit', onCreateKey);
  integrationsForm?.addEventListener('submit', onSaveIntegrations);
  memberForm?.addEventListener('submit', onAddMember);
  root.addEventListener('click', onRootClick);
  document.addEventListener('keydown', onKeydown);
  get('#admin-refresh')?.addEventListener('click', () => { if (!busy) void loadOverview(); });
  get('#admin-theme')?.addEventListener('click', () => {
    currentTheme = currentTheme === 'dark' ? 'light' : 'dark';
    saveTheme(currentTheme);
    render();
  });
  get('#admin-logout')?.addEventListener('click', () => {
    authenticated = false;
    overview = null;
    created = null;
    errorMessage = '';
    noticeMessage = 'Sessão encerrada; a credencial foi descartada.';
    api.setToken('');
    render();
    get<HTMLInputElement>('#admin-token')?.focus();
  });

  render();
  return {
    unmount: () => {
      api.setToken('');
      created = null;
      document.removeEventListener('keydown', onKeydown);
      root.removeEventListener('click', onRootClick);
      root.innerHTML = '';
    },
  };
}
