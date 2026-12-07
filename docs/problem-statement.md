# Problem statement

## Problem

Intrusion detection systems report each rule match separately. One port scan or password-guessing run produces dozens of near-identical lines, and the rule names assume prior knowledge. Students in a networking lab can see that something fired but struggle to say what happened, how urgent it is, and what to do.

## Aim

Build a lab tool that turns raw Suricata alerts into a short ranked list of incidents, each with a plain-language explanation and a suggested action, while keeping the decision with a person.

## Objectives

1. Generate repeatable attack and benign traffic in an isolated network and detect it with Suricata and locally written rules.
2. Group related alerts with a deterministic method and report the reduction (alerts per group).
3. Rank groups with a transparent score a student can verify by hand.
4. Explain each group with an LLM and suggest one action from a fixed list.
5. Treat alert content as hostile: demonstrate a prompt injection attempt and the controls against it.
6. Evaluate explanations against a hand-labelled set and state the limits.

## Scope

In: lab traffic, signature-based alerts, advisory output, one machine.
Out: real networks, automatic blocking, training a model, production hardening.

## Expected outcome

A working demo, an evaluation table, and lab exercises. No performance figure is claimed until measured.

## Team

Faculty in charge: `<to fill>` · Students: `<to fill>` · Start: `<to fill>` · End: `<to fill>`
