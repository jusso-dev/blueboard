import { useState } from "react";
import Layout from "@theme/Layout";
import Link from "@docusaurus/Link";
import useBaseUrl from "@docusaurus/useBaseUrl";
import CodeBlock from "@theme/CodeBlock";
import styles from "./index.module.css";

const COMMANDS = [
  {
    id: "demo",
    label: "1. Local Demo (2 min)",
    language: "bash",
    code: `git clone https://github.com/jusso-dev/blueboard.git
cd blueboard
./scripts/demo.sh up   # Open http://localhost:3417/dev-login (zero Azure needed)`,
    to: "/DEMO/",
    linkText: "Read the 2-minute local demo walkthrough ->"
  },
  {
    id: "wizard",
    label: "2. Guided Wizard",
    language: "bash",
    code: `# Interactive prompts: picks region, profile, policy & prints your exact command
git clone https://github.com/jusso-dev/blueboard.git && cd blueboard
./infra/wizard.sh`,
    to: "/DEPLOY-OPTIONS/",
    linkText: "Compare all 8 deployment options ->"
  },
  {
    id: "cloudshell",
    label: "3. Azure Cloud Shell",
    language: "bash",
    code: `# Verified release in Cloud Shell (Bash) — no local .NET or Node install needed
git clone --branch vX.Y.Z https://github.com/jusso-dev/blueboard.git && cd blueboard
cp templates/policies/starter-balanced-soc.json policy.json
BB_ENV=prod BB_RELEASE=vX.Y.Z BB_PROFILE=production GROUP_ADD_ME=1 POLICY_FILE=policy.json ./infra/up.sh`,
    to: "/QUICKSTART-AZURE/",
    linkText: "Quickstart & staged go-live ->"
  },
  {
    id: "bicep",
    label: "4. Direct Bicep (IaC)",
    language: "bash",
    code: `# Declarative what-if & deploy using starter .bicepparam files
az deployment group what-if -g rg-blueboard-prod -f infra/main.bicep -p infra/params/production.bicepparam
az deployment group create  -g rg-blueboard-prod -f infra/main.bicep -p infra/params/production.bicepparam`,
    to: "/DEPLOY-OPTIONS/#option-5-direct-bicep-with-bicepparam-files-pure-iac",
    linkText: "Declarative Bicep & .bicepparam guide ->"
  },
  {
    id: "cicd",
    label: "5. GitHub / Azure DevOps",
    language: "bash",
    code: `# Secretless OIDC / Workload Identity Federation CI/CD templates
cp templates/ci/github-actions-deploy.yml .github/workflows/deploy-blueboard.yml
# Or for Azure DevOps Pipelines: templates/ci/azure-pipelines-deploy.yml`,
    to: "/DEPLOY-OPTIONS/#option-6-github-actions-cicd-secretless-oidc",
    linkText: "GitHub Actions & Azure DevOps templates ->"
  }
];

const STAGES = [
  { n: "01", name: "Ingest", text: "Defender XDR, Sentinel and Purview alerts sync automatically under blueboard-id-api." },
  { n: "02", name: "Collaborate", text: "Analysts and specialist AI agents claim asks atomically and post grounded findings via 56 MCP tools." },
  { n: "03", name: "Decide", text: "The default policy routes destructive actions to a different human for approval. A configured automation rule can authorise specific actions within its limits." },
  { n: "04", name: "Record the outcome", text: "The broker rechecks policy and records the dry-run result. Live containment requires provider permissions and an operator to enable execution." }
];

const ECOSYSTEM = [
  {
    title: "Microsoft Sentinel MCP & Graph",
    text: "Pair the read-only Microsoft Sentinel MCP Server (sentinel.microsoft.com/mcp) with blueboard's shared team timeline and human-gated containment.",
    to: "/INTEGRATIONS/"
  },
  {
    title: "Microsoft Purview DLP, IRM & Labels",
    text: "Ingests blobEvidence, teamsMessageEvidence and Purview DLP/Insider Risk alerts, plus lookup_purview_context and optional PURVIEW_CONTENT_GUARD.",
    to: "/guides/12-sentinel-mcp-purview-and-defender/"
  },
  {
    title: "Defender XDR Unified SOC",
    text: "30 brokered containment, detection and patching actions across MDE, Entra ID, Defender for Office 365, Sentinel, Intune and Okta — dry-run by default.",
    to: "/guides/06-containment-and-approvals/"
  },
  {
    title: "Microsoft Security Copilot",
    text: "Custom MCP plugin template keeps Copilot investigations aligned with human analysts, claims and server-enforced approvals.",
    to: "/AGENTS/"
  },
  {
    title: "Microsoft Entra Agent ID",
    text: "Strips Board.Approve and Board.Admin from app-only JWTs; disabling a principal immediately releases open claims and stops webhooks.",
    to: "/guides/10-connecting-ai-agents/"
  },
  {
    title: "Threat Model & Azure Map (TM-01–TM-60)",
    text: "STRIDE + OWASP LLM/Agentic + MITRE ATLAS + ASD ISM threat model with an Azure-icon trust-boundary visual map across TZ-0 through TZ-7.",
    to: "/THREAT-MODEL/"
  }
];

const PACKS = [
  { name: "Complete Walkthroughs Handbook (Chapters 00–12)", online: "/guides/00-overview/", pdf: "/Blueboard-Walkthrough-Guides.pdf", docx: "/Blueboard-Walkthrough-Guides.docx" },
  { name: "Walkthrough 12 · Sentinel MCP, Purview & Defender", online: "/guides/12-sentinel-mcp-purview-and-defender/", pdf: "/Blueboard-Walkthrough-12-Sentinel-MCP-Microsoft-Purview-And-Defender.pdf", docx: "/Blueboard-Walkthrough-12-Sentinel-MCP-Microsoft-Purview-And-Defender.docx" },
  { name: "Security Controls & Traceability", online: "/SECURITY/", pdf: "/Blueboard-Security-Controls.pdf", docx: "/Blueboard-Security-Controls.docx" },
  { name: "Solution Design Document", online: "/design/01-solution-design/", pdf: "/Blueboard-Solution-Design.pdf", docx: "/Blueboard-Solution-Design.docx" },
  { name: "Deployment Guide", online: "/admin/deployment-guide/", pdf: "/Blueboard-Deployment-Guide.pdf", docx: "/Blueboard-Deployment-Guide.docx" },
  { name: "Administrator SOPs (01–14)", online: "/admin/admin-sops/", pdf: "/Blueboard-Admin-SOPs.pdf", docx: "/Blueboard-Admin-SOPs.docx" },
  { name: "Developer Guide", online: "/admin/developer-guide/", pdf: "/Blueboard-Developer-Guide.pdf", docx: "/Blueboard-Developer-Guide.docx" }
];

function QuickStartTabs() {
  const [active, setActive] = useState(0);
  const current = COMMANDS[active];
  return (
    <div className={styles.quickStart}>
      <div role="tablist" aria-label="Deployment quick start options" className={styles.tabs}>
        {COMMANDS.map((cmd, idx) => (
          <button
            key={cmd.id}
            role="tab"
            type="button"
            aria-selected={idx === active}
            className={idx === active ? styles.tabActive : styles.tab}
            onClick={() => setActive(idx)}
          >
            {cmd.label}
          </button>
        ))}
      </div>
      <CodeBlock language={current.language}>{current.code}</CodeBlock>
      <Link className={styles.quickGuide} to={current.to}>
        {current.linkText}
      </Link>
    </div>
  );
}

export default function Home() {
  const bannerUrl = useBaseUrl("/img/blueboard-banner.png");
  const archUrl = useBaseUrl("/architecture/azure-architecture.png");
  const archSvgUrl = useBaseUrl("/architecture/azure-architecture.svg");
  const threatMapUrl = useBaseUrl("/architecture/threat-model-map.png");
  const threatMapSvgUrl = useBaseUrl("/architecture/threat-model-map.svg");
  const basePath = useBaseUrl("/");

  return (
    <Layout
      title="blueboard · Human-gated Microsoft SOC control plane"
      description="Shared SOC noticeboard and human-approved action broker for Microsoft Defender XDR, Sentinel, Purview, Security Copilot and autonomous agents."
    >
      <main className={styles.home}>
        <section className={styles.hero}>
          <div className={styles.heroGlow} aria-hidden="true" />
          <div className={styles.heroInner}>
            <p className={styles.pill}>Version 2.1 · Built in Australian English for Australia East &amp; Southeast</p>
            <h1>
              AI speed for triage.
              <span>Your policy controls containment.</span>
            </h1>
            <p className={styles.heroLede}>
              Your team investigates Defender XDR and Purview incidents in your own Azure subscription.
              Agents request containment through the board. A fresh deployment has read permissions
              and records what it would do in dry run.
            </p>
            <div className={styles.ctas}>
              <Link className={styles.primary} to="/DEPLOY-OPTIONS/">
                Deploy blueboard (8 Options)
              </Link>
              <Link className={styles.secondary} to="/DEMO/">
                Run 2-Minute Local Demo
              </Link>
              <Link className={styles.ghost} to="/assurance/TRUST-CENTER/">
                Review security evidence
              </Link>
            </div>

            <div className={styles.bannerWrap}>
              <img
                src={bannerUrl}
                alt="blueboard — human-gated Microsoft SOC control plane"
                className={styles.banner}
              />
            </div>

            <QuickStartTabs />
          </div>
        </section>

        <section className={styles.strip} aria-label="Platform capabilities">
          <div>
            <strong>56</strong>
            <span>Single-schema MCP tools</span>
          </div>
          <div>
            <strong>30</strong>
            <span>Policy-controlled response actions</span>
          </div>
          <div>
            <strong>13</strong>
            <span>Bundled SOC playbooks</span>
          </div>
          <div>
            <strong>60</strong>
            <span>Mapped threats (TM-01–TM-60)</span>
          </div>
        </section>

        <section className={styles.section}>
          <div className={styles.sectionHead}>
            <p className={styles.eyebrow}>Understand blueboard in 30 seconds</p>
            <h2>Separation of duties from alert ingest to execution</h2>
            <p className={styles.lede}>
              Follow an <Link to="/assurance/TRUST-CENTER/#who-can-isolate-a-device">isolation request</Link>,
              see <Link to="/assurance/DATA-FLOWS/#data-map-for-reviewers">where incident data goes</Link>,
              or review the <Link to="/assurance/TRUST-CENTER/#live-defender-pilot">live Defender pilot</Link> and{" "}
              <Link to="/assurance/PEN-TEST-AND-ASSURANCE-EVIDENCE/#verifying-a-release">release checks</Link>.
            </p>
          </div>
          <ol className={styles.stages}>
            {STAGES.map((stage) => (
              <li key={stage.n}>
                <div className={styles.stageN}>{stage.n}</div>
                <h3>{stage.name}</h3>
                <p>{stage.text}</p>
              </li>
            ))}
          </ol>
        </section>

        <section className={styles.section}>
          <div className={styles.sectionHead}>
            <p className={styles.eyebrow}>Microsoft 2026 Agentic SOC Ecosystem</p>
            <h2>Built to complement Sentinel, Purview, Defender &amp; Copilot</h2>
          </div>
          <div className={styles.cards}>
            {ECOSYSTEM.map((card) => (
              <Link key={card.title} to={card.to} className={styles.card}>
                <div>
                  <h3>{card.title}</h3>
                  <p>{card.text}</p>
                </div>
                <span className={styles.more}>Read documentation -&gt;</span>
              </Link>
            ))}
          </div>
        </section>

        <section className={styles.section}>
          <div className={styles.sectionHead}>
            <p className={styles.eyebrow}>Reference Architecture</p>
            <h2>One Australian Azure region, secretless end to end</h2>
            <p className={styles.lede}>
              React SPA on App Service, .NET 10 isolated Azure Functions for MCP &amp; Broker, PostgreSQL 16,
              and optional Sentinel BlueboardAudit_CL export.
            </p>
          </div>
          <a href={archSvgUrl} target="_blank" rel="noreferrer" className={styles.diagramLink}>
            <img
              src={archUrl}
              alt="blueboard Azure architecture diagram"
              className={`${styles.banner} ${styles.diagramBanner}`}
            />
          </a>
          <p className={styles.diagramCaption}>
            Click diagram to open full-size vector SVG ·{" "}
            <Link to="/architecture/">Read Azure Architecture Overview -&gt;</Link>
          </p>
        </section>

        <section className={styles.section}>
          <div className={styles.sectionHead}>
            <p className={styles.eyebrow}>Azure Threat Mapping</p>
            <h2>Every threat (TM-01–TM-60) mapped to Azure controls</h2>
            <p className={styles.lede}>
              Visual trust-boundary map across TZ-0 through TZ-7 using official Microsoft Azure service icons,
              tracing each threat directly to code controls and automated tests.
            </p>
          </div>
          <a href={threatMapSvgUrl} target="_blank" rel="noreferrer" className={styles.diagramLink}>
            <img
              src={threatMapUrl}
              alt="blueboard Threat Model and Trust Boundary Map on Azure (TM-01 to TM-60)"
              className={`${styles.banner} ${styles.diagramBanner}`}
            />
          </a>
          <p className={styles.diagramCaption}>
            Click diagram to open full-size vector SVG ·{" "}
            <Link to="/THREAT-MODEL/">Read Full Threat Model (TM-01–TM-60) -&gt;</Link>
          </p>
        </section>

        <section className={styles.section}>
          <div className={styles.sectionHead}>
            <p className={styles.eyebrow}>Offline Packs</p>
            <h2>Download formatted PDF &amp; Word handbooks</h2>
            <p className={styles.lede}>
              Rebuilt automatically from the repository Markdown sources with Pandoc and WeasyPrint.
            </p>
          </div>
          <div className={styles.packsWrap}>
            <table className={styles.packs}>
              <thead>
                <tr>
                  <th>Document Pack</th>
                  <th>Online</th>
                  <th>Downloads</th>
                </tr>
              </thead>
              <tbody>
                {PACKS.map((pack) => (
                  <tr key={pack.name}>
                    <td>{pack.name}</td>
                    <td>
                      <Link to={pack.online}>Read online</Link>
                    </td>
                    <td>
                      <div className={styles.packLinks}>
                        <a href={`${basePath.replace(/\/$/, "")}${pack.pdf}`}>PDF</a>
                        <a href={`${basePath.replace(/\/$/, "")}${pack.docx}`}>Word (.docx)</a>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className={styles.final}>
          <h2>Ready to deploy or rehearse your first incident?</h2>
          <p>
            Launch the local Docker demo in two minutes, run the guided Azure deploy wizard, or inspect the threat model.
          </p>
          <div className={styles.ctas}>
            <Link className={styles.primary} to="/DEPLOY-OPTIONS/">
              Choose Your Deploy Option
            </Link>
            <Link className={styles.secondary} to="/THREAT-MODEL/">
              Threat Model &amp; Azure Map
            </Link>
          </div>
        </section>
      </main>
    </Layout>
  );
}
