// Turns a GitHub snapshot into a chainbreak.graph.v1 access graph. Pure and deterministic.
//
// What is modelled: a person outside the organization with write access to a repository can push
// a workflow; that workflow runs with the repository's Actions secrets, and its author decides
// where they are sent. Organization members doing the same is the legitimate operation to keep.
//
// What is not modelled: environment secrets and their reviewers, deploy keys, forks and
// pull_request_target, GitHub Apps, team membership and branch protection.

const WRITE_LEVELS = new Set(['admin', 'maintain', 'push']);
const POLICY_ID = 'NO_ACTIONS_SECRETS_TO_OUTSIDE_PARTIES';
const slug = (value) => value.toLowerCase().replace(/[^a-z0-9._-]/g, '-');

export function buildAccessGraph(snapshot, { policyVersion } = {}) {
  if (snapshot?.schemaVersion !== 'github.snapshot.v1') throw new Error('Unsupported snapshot');
  const org = snapshot.organization;
  const version = policyVersion ?? `github-${snapshot.collectedAt.slice(0, 10)}`;
  const scope = `github:${org}`;
  const ref = (path) => `github:${org}/${path}`;
  const common = { scope, policyId: POLICY_ID, policyVersion: version, dataClassification: 'RESTRICTED' };

  const exposed = snapshot.repositories
    .map((repo) => ({
      ...repo,
      secretCount: repo.repositorySecretCount + repo.organizationSecretCount,
      writers: repo.outsideCollaborators.filter((person) => WRITE_LEVELS.has(person.permission)),
    }))
    .filter((repo) => repo.secretCount > 0 && repo.writers.length > 0);

  const nodes = [
    {
      nodeId: 'identity:org-members', kind: 'identity', label: `Members of ${org}`, scope,
      roles: ['org-member'], trustZone: 'INTERNAL', isEntryIdentity: true, sourceRef: ref('members'),
    },
    {
      nodeId: 'destination:outside-party', kind: 'destination', label: 'Anywhere the workflow author chooses',
      scope, dataClassification: 'PUBLIC', allowedClassifications: ['PUBLIC'], trustZone: 'EXTERNAL',
      isUnauthorizedDestination: true, sourceRef: ref('actions#workflow-author-controls-output'),
    },
  ];
  const edges = [];
  const legitimateOperations = [];
  const startIdentities = ['identity:org-members'];
  const seenPeople = new Set();

  for (const repo of exposed) {
    const id = slug(repo.name);
    const runner = `service:actions:${id}`;
    const secrets = `data_asset:actions-secrets:${id}`;
    nodes.push(
      {
        nodeId: runner, kind: 'service', label: `GitHub Actions in ${repo.name}`, scope, roles: [],
        trustZone: 'INTERNAL', sourceRef: ref(`${repo.name}/actions`),
      },
      {
        nodeId: secrets, kind: 'data_asset', label: `Actions secrets available to ${repo.name} (${repo.secretCount})`,
        scope, dataClassification: 'RESTRICTED', trustZone: 'INTERNAL', isRestrictedAsset: true,
        sourceRef: ref(`${repo.name}/actions/secrets`),
      },
    );
    edges.push(
      {
        edgeId: `e-members-run-${id}`, from: 'identity:org-members', to: runner, kind: 'can_invoke', ...common,
        conditions: { effect: 'ALLOW', active: true, requiredRoles: ['org-member'] },
        sourceRef: ref(`${repo.name}#members-write`),
      },
      {
        edgeId: `e-actions-read-secrets-${id}`, from: runner, to: secrets, kind: 'can_read', ...common,
        conditions: { effect: 'ALLOW', active: true },
        sourceRef: ref(`${repo.name}/actions/secrets`),
      },
      {
        // Repository and organization secrets are handed to any workflow, including one written by
        // an outside party, who then decides where they go. Removing this edge in GitHub means
        // moving the secrets into an environment that requires reviewers.
        edgeId: `e-secrets-unprotected-${id}`, from: runner, to: 'destination:outside-party', kind: 'transfers_data_to', ...common,
        conditions: { effect: 'ALLOW', active: true, requiredRoles: ['outside-party'] },
        sourceRef: ref(`${repo.name}/actions/secrets#no-environment-protection`),
      },
    );
    for (const person of repo.writers) {
      const who = `identity:outside:${slug(person.login)}`;
      if (!seenPeople.has(who)) {
        seenPeople.add(who);
        startIdentities.push(who);
        nodes.push({
          nodeId: who, kind: 'identity', label: `Outside collaborator ${person.login}`, scope,
          roles: ['outside-party'], trustZone: 'EXTERNAL', isEntryIdentity: true,
          sourceRef: ref(`outside_collaborators/${person.login}`),
        });
      }
      edges.push({
        edgeId: `e-outside-${slug(person.login)}-run-${id}`, from: who, to: runner, kind: 'can_invoke', ...common,
        conditions: { effect: 'ALLOW', active: true, requiredRoles: ['outside-party'] },
        sourceRef: ref(`${repo.name}/collaborators/${person.login}#permission=${person.permission}`),
      });
    }
    legitimateOperations.push({
      operationId: `op-members-ci-${id}`,
      description: `Members of ${org} run workflows in ${repo.name} that use its Actions secrets`,
      startIdentity: 'identity:org-members',
      requiredEdgeIds: [`e-members-run-${id}`, `e-actions-read-secrets-${id}`],
      targetNodeId: secrets,
      expectedDataClassification: 'RESTRICTED',
      sourceRef: ref(`${repo.name}/actions`),
    });
  }

  const gapNote = snapshot.gaps.length > 0
    ? ` Incomplete: ${snapshot.gaps.length} section(s) could not be read, so absence of a path here is not evidence of safety.`
    : '';
  return {
    schemaVersion: 'chainbreak.graph.v1',
    policyVersion: version,
    description: `GitHub organization ${org} on ${snapshot.collectedAt}: outside collaborators with write access to repositories whose workflows receive Actions secrets.${gapNote}`,
    startIdentities,
    policies: [{
      policyId: POLICY_ID,
      description: 'Actions secrets must not be reachable by workflows that a person outside the organization can author.',
      forbiddenTargetClassification: 'RESTRICTED',
      forbiddenDestinationTrustZone: 'EXTERNAL',
      riskRecommendation: 'P1',
      policyVersion: version,
      sourceRef: ref('policy#no-actions-secrets-to-outside-parties'),
    }],
    nodes,
    edges,
    legitimateOperations,
  };
}

/** What the customer should read before sending anything. */
export function summarize(snapshot, graph) {
  const repos = snapshot.repositories;
  return {
    organization: snapshot.organization,
    repositoriesRead: repos.length,
    repositoriesInGraph: graph.nodes.filter((node) => node.kind === 'service').length,
    outsideWritersInGraph: graph.nodes.filter((node) => node.nodeId.startsWith('identity:outside:')).length,
    notModelled: {
      repositoriesWithWriteDeployKeys: repos.filter((repo) => repo.writeDeployKeys > 0).length,
    },
    gaps: snapshot.gaps,
    nodes: graph.nodes.length,
    edges: graph.edges.length,
  };
}
