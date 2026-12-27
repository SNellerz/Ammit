import React from 'react';
import Head from '@docusaurus/Head';
import Link from '@docusaurus/Link';
import useBaseUrl from '@docusaurus/useBaseUrl';
import styles from './styles.module.css';

const capabilities = [
  {
    title: 'Inspect the runtime',
    description: 'See configuration, privileges, mounts, networking, limits, and resource pressure in one pass.',
    command: 'ammit all api'
  },
  {
    title: 'Judge security posture',
    description: 'Audit runtimes and artifacts with coverage, unknown states, and evidence-backed attack paths.',
    command: 'ammit audit --all --format ai'
  },
  {
    title: 'Automate confidently',
    description: 'Consume versioned JSON, SARIF, deterministic exit codes, and stable rule identifiers.',
    command: 'ammit audit api --format json-compact'
  },
  {
    title: 'Connect your agents',
    description: 'Expose audits, coverage, attack paths, and remediation verification through a read-only MCP server.',
    command: 'ammit mcp'
  }
];

const trustSignals = [
  ['Zero Go dependencies', 'One static binary with a small operational footprint.'],
  ['Read-only by construction', 'No workload, daemon, cluster, or image mutation tools are exposed.'],
  ['Stable machine contract', 'Schema version 1, stable rule IDs, and deterministic exits.'],
  ['Release provenance', 'Checksums, SPDX SBOMs, keyless signatures, and SLSA attestations.']
];

const faqs = [
  ['Does Ammit change my containers?', 'No. Ammit and its MCP server use read-only API and command inspection paths. They do not start, stop, create, or remove workloads.'],
  ['Can Ammit run in CI?', 'Yes. Use JSON compact or SARIF output with deterministic exit codes and a --fail-on severity threshold. Exit 20 means the scan completed and policy was not met.'],
  ['Does Ammit require Trivy?', 'No. Built-in configuration and daemon checks work without Trivy. Enable --cve for optional package, secret, or misconfiguration scanning when Trivy is available.'],
  ['How do I reference a finding?', 'Use its stable AMMIT-<AREA>-<NNN> identifier. The ID is suitable for policy, automation, links, and generated rule documentation.']
];

export default function ProductHome() {
  const mark = useBaseUrl('/img/branding/ammit-mark-navbar-dark.svg');
  const faqSchema = JSON.stringify({
    '@context': 'https://schema.org',
    '@type': 'FAQPage',
    mainEntity: faqs.map(([question, answer]) => ({
      '@type': 'Question',
      name: question,
      acceptedAnswer: {'@type': 'Answer', text: answer}
    }))
  });

  return (
    <main className={styles.homepage}>
      <Head>
        <script type="application/ld+json">{faqSchema}</script>
      </Head>
      <section className={styles.hero} aria-labelledby="hero-title">
        <div className={styles.heroCopy}>
          <span className={styles.eyebrow}>Open-source container security</span>
          <h1 id="hero-title">
            Clear verdicts for <span>every container.</span>
          </h1>
          <p className={styles.lede}>
            Inspect runtime configuration, resource pressure, network posture, and security risk from one
            zero-dependency CLI.
          </p>
          <div className={styles.actions}>
            <Link className="button button--primary button--lg" to="/quickstart">
              Start in two minutes
            </Link>
            <Link className="button button--secondary button--lg" to="/checks">
              Explore the checks
            </Link>
          </div>
          <div className={styles.install}>
            <code>go install github.com/SNellerz/Ammit/cmd/ammit@latest</code>
          </div>
          <ul className={styles.heroFacts} aria-label="Product highlights">
            <li>Static binary</li>
            <li>Linux, macOS, Windows</li>
            <li>No runtime service</li>
          </ul>
        </div>

        <div className={styles.terminal} aria-label="Example Ammit scan output">
          <div className={styles.terminalTop}>
            <span aria-hidden="true" />
            <span aria-hidden="true" />
            <span aria-hidden="true" />
            <strong>ammit audit api</strong>
          </div>
          <div className={styles.terminalBody}>
            <p><span className={styles.prompt}>$</span> ammit audit api</p>
            <p className={styles.muted}>container  api-prod</p>
            <p><b className={styles.critical}>CRITICAL</b> Privileged mode</p>
            <p><b className={styles.high}>HIGH</b> Sensitive host path mounted</p>
            <p><b className={styles.medium}>MEDIUM</b> No PID limit</p>
            <p><b className={styles.pass}>PASS</b> Runs as non-root</p>
            <p className={styles.rule}>AMMIT-PRIV-001</p>
            <div className={styles.verdict}>
              <img src={mark} width="28" height="28" alt="" />
              <span>Verdict <strong>DEVOURED</strong></span>
            </div>
          </div>
        </div>
      </section>

      <section className={styles.section} aria-labelledby="capabilities-title">
        <div className={styles.sectionHeading}>
          <span className={styles.eyebrow}>One operator workflow</span>
          <h2 id="capabilities-title">Inspect, explain, and act.</h2>
          <p>Use the same evidence for an interactive investigation, a pipeline gate, or an agent tool.</p>
        </div>
        <div className={styles.capabilityGrid}>
          {capabilities.map((capability) => (
            <article className={styles.capability} key={capability.title}>
              <h3>{capability.title}</h3>
              <p>{capability.description}</p>
              <code>{capability.command}</code>
            </article>
          ))}
        </div>
      </section>

      <section className={`${styles.section} ${styles.workflow}`} aria-labelledby="workflow-title">
        <div className={styles.sectionHeading}>
          <span className={styles.eyebrow}>From signal to decision</span>
          <h2 id="workflow-title">A report you can explain and automate.</h2>
        </div>
        <ol className={styles.steps}>
          <li>
            <span>01</span>
            <div><h3>Collect once</h3><p>Ammit normalizes runtime, cluster, or artifact evidence without mutating source state.</p></div>
          </li>
          <li>
            <span>02</span>
            <div><h3>Evaluate by stable ID</h3><p>Every finding points to generated documentation with context and remediation.</p></div>
          </li>
          <li>
            <span>03</span>
            <div><h3>Apply policy</h3><p>Suppress known exceptions, override severity, and fail only on your agreed threshold.</p></div>
          </li>
          <li>
            <span>04</span>
            <div><h3>Publish evidence</h3><p>Send typed JSON, compact AI output, or SARIF to CI, ticketing, dashboards, and agents.</p></div>
          </li>
        </ol>
      </section>

      <section className={styles.section} aria-labelledby="trust-title">
        <div className={styles.trustHeader}>
          <div>
            <span className={styles.eyebrow}>Designed for high-trust environments</span>
            <h2 id="trust-title">Minimal footprint. Explicit boundaries.</h2>
          </div>
          <Link to="/security">Read the security model →</Link>
        </div>
        <div className={styles.trustGrid}>
          {trustSignals.map(([title, description]) => (
            <div key={title}>
              <h3>{title}</h3>
              <p>{description}</p>
            </div>
          ))}
        </div>
      </section>

      <section className={`${styles.section} ${styles.faq}`} aria-labelledby="faq-title">
        <div className={styles.sectionHeading}>
          <span className={styles.eyebrow}>Common questions</span>
          <h2 id="faq-title">Built to be understood.</h2>
        </div>
        <div className={styles.faqList}>
          {faqs.map(([question, answer]) => (
            <details key={question}>
              <summary>{question}</summary>
              <p>{answer}</p>
            </details>
          ))}
        </div>
      </section>

      <section className={`${styles.section} ${styles.finalCta}`} aria-labelledby="final-title">
        <div>
          <span className={styles.eyebrow}>Ready for runtimes, clusters, and artifacts</span>
          <h2 id="final-title">Give every container a clear verdict.</h2>
          <p>Install the binary and audit Docker, Podman, OCI, Compose, containerd, or Kubernetes targets.</p>
        </div>
        <Link className="button button--primary button--lg" to="/quickstart">
          Install Ammit
        </Link>
      </section>
    </main>
  );
}
