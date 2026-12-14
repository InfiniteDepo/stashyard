---
title: "0001. Record architecture decisions"
description: "ADR 0001: Stashyard records significant architecture decisions as short markdown files in docs/adr, so their reasons outlive pull request threads and chats."
---
# 0001. Record architecture decisions

- Status: accepted
- Date: 2026-12-10

## Context

Stashyard is a public project that expects many contributors. Decisions made early (storage model, HA design,
format boundaries) constrain everything later, and their reasons are lost if they live only in PR threads.

## Decision

Record significant decisions as short Markdown ADRs in `docs/adr/`, numbered sequentially, using
`0000-template.md`. `docs/requirements.md` remains the source of truth for scope; ADRs explain how we meet it.

## Consequences

A PR that changes architecture adds or supersedes an ADR. Reviewers can point to an ADR instead of re-arguing.
