# ConsequenceOS

A policy gate between AI agents and the tools they call. It decides whether each call may proceed, and gives the receiving system proof of that decision.

## Language

**Receipt**:
A signed, single-use authorization for one exact call, issued before the call is forwarded and checked by the receiver before it acts.
_Avoid_: Token, permit, capability, approval

**Approval**:
A named human's decision to let one held call proceed. An approval can lead to a receipt; it is not the receipt.
_Avoid_: Receipt, consent, sign-off

**Consequence**:
The assessed effect of one specific call (this tool with these arguments): its score, how reversible it is, and how far it reaches.
_Avoid_: Risk, severity, impact

**Subject**:
What a call acts on, such as one order, as the arguments named in the config's `subjects` say. Two calls on one subject are different calls when other arguments differ.
_Avoid_: Target (a consequence fact), resource, object

**Tool risk**:
The part of a consequence that depends only on which tool is called, whatever its arguments.
_Avoid_: Tool consequence, tool score
