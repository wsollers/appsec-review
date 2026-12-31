---
name: outside-input-routes
description: Use the precomputed routes of outside input into C and C++ code for what they show, and never read a missing route as proof.
metadata:
  audience: runtime-worker
---

# Routes of outside input

Before the review an analysis of each C and C++ build recorded where input from outside enters
(network, inter-process, file, command line, environment) and which functions it is known to reach.
Other languages are not in it.

Use the lookup to choose where to read: list the entry places of a file or folder, ask how input gets
to a function or a source line, or follow what one entry place leads to. Then read the code of the
steps. The route gives the order of the calls; the source shows which value is passed on and what
checks it.

What a row shows:
- A step marked `exact` is a call the build resolved. A step marked `possible` is one of several
  targets, a callback or an assumed link, and may not happen. One known target of an indirect call
  does not mean there is no other.
- A declared entry place comes from the operator. A place where data is passed on got its data from
  another place in the program; look for that place too.
- A route shows how code that takes in outside input can get to this code. It does not show that the
  claimed value comes from there, nor that a check on the way fails. Take both from the source.

What it never shows: that input cannot get somewhere. No known route, a function that is not known, an
index that is missing, a list that was cut or a search that ran out of time are gaps. None of them
supports a claim that code is unreachable, dead or safe, and none is a reason to skip an area. A
refutation needs source, build or configuration evidence of the break itself.

Cite a row together with the source lines of the steps that carry the claim. Say which steps are only
possible, and name steps that were left out because their files are not shown.
