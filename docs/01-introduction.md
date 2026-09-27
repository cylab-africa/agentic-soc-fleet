# Introduction

## Purpose

This guide walks through deploying three OpenClaw agents that work together as a defensive and offensive security fleet:

Orchestrator — a central agent that delegates forensic investigations to security nodes and aggregates their findings.

Security Node (Client) — an agent installed on monitored hosts that performs triage, forensics, and (when authorized) remediation in response to SIEM alerts.

Pentest Agent — an agent on a Kali Linux host that conducts web-application penetration tests against authorized targets.

The orchestrator and security node communicate over the Model Context Protocol (MCP) with mutual TLS and bearer-token auth — the orchestrator calls each node's investigate tool to dispatch work, and each node calls the orchestrator's submit_report tool to return findings. The pentest agent generates SIEM activity that can be investigated through the orchestrator, closing the red/blue feedback loop.

## Architecture Overview

The fleet consists of three systems:

![Agentic SOC Fleet architecture](figures/architecture.png)

*Figure 1. Component responsibilities and information flow. Numbers indicate sequence, not protocol steps. The pentest agent is shown for completeness; its materials are not yet included in this repository.*

| Role | Description |
|---|---|
| Orchestrator | Central command node. Receives reports from security nodes, delegates investigations, and surfaces findings to the human operator. |
| Security Node | Linux host under defensive monitoring. Executes forensic collection and remediation via skills. Exposes an investigate MCP tool to the orchestrator and returns reports by calling the orchestrator's submit_report tool. |
| Pentest Agent | Kali Linux host used to conduct authorized penetration tests. Generates SIEM activity for defensive correlation. |

## Placeholder Conventions

This guide uses placeholder values throughout. Replace each placeholder with the actual value for your environment before running any command.

| Placeholder | Meaning |
|---|---|
| <ORCHESTRATOR_IP> | IP address of the orchestrator host (e.g., 10.0.0.10) |
| <CLIENT_IP> | IP address of the security node (e.g., 10.0.0.20) |
| <CLIENT_HOSTNAME> | Hostname of the security node. Used in its certificate SAN and as its MCP server name, and must equal the host.name value in that host's SIEM alerts ([03-orchestrator-setup.md](03-orchestrator-setup.md)). |
| <CLIENT_INVOKE_TOKEN> | Bearer token the orchestrator presents when calling the node's investigate MCP tool |
| <LITELLM_API_KEY> | Your API key for the LiteLLM gateway |
| <LITELLM_GATEWAY_URL> | Base URL of your LiteLLM gateway |
| <REPORT_INGEST_TOKEN> | Bearer token each node presents when calling the orchestrator's submit_report MCP tool |
| <SERVICE_USER> | Local account that runs the OpenClaw services (e.g., administrator). Must be the account that installed OpenClaw. |
| <ORCHESTRATOR_HOSTNAME> | Hostname of the orchestrator host, used in its certificate SAN |
| <OPENCLAW_BINARY_PATH> | Absolute path to the openclaw binary from 'which openclaw' (e.g., /home/administrator/.npm-global/bin/openclaw) |
| <FLEET_SUBNET_CIDR> | Private subnet shared by the fleet, for firewall scoping (e.g., 10.0.0.0/24) |
| <ORGANIZATION> | Organization name embedded in the fleet CA certificate subject |
| <ELASTIC_URL> | Base URL of the Elastic cluster serving the alerts indices (e.g., https://elastic.example.edu:9200) |
| <ELASTIC_API_KEY> | Read-only Elastic API key scoped to the alerts indices |
| <ALERT_POLL_SCHEDULE> | Cron expression controlling how often the orchestrator polls for alerts (default 0 * * * *, hourly) |
| <ALERT_LOOKBACK> | Bounded window used on the first poll only, before a cursor exists (e.g., 24h) |
| <HOST_NAME> | Value of the host.name field in SIEM alerts. Each node's MCP server is registered under this exact name ([03-orchestrator-setup.md](03-orchestrator-setup.md)), so it doubles as <CLIENT_HOSTNAME>. |
