# ADR-0010: Tenancy: N independently rooted fleets, one operator view
Status: accepted (operator, 2026-12-05). Date: 2026-12-05.

## Decision
An operator (an MSP, a vendor, a provider) runs one control plane that hosts several fleets, each with its own fleet
root, approver keys and witness arrangements held by that customer. The operator gets one view across them; evidence
is exported per fleet. No fleet's keys can sign for another.

## Why
The proof only convinces between parties that distrust each other if the customer holds its own root and approvers.
Cost: one key ceremony per customer, to be made short and scripted (phase 4 work, case to be
added with the ceremony tooling).
