"""The answers of ``object_facts`` for every fact of the contracts that share a build.

A program is followed once, for the facts of all contracts that name it. What holds for a fact is the
union over the programs of its contract, so a function is cleared only if no program lets it get to the
object.
"""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from ..determination.component import ComponentContract, ExternalAssumption
from ..determination.inventory import CallGraph, SnapshotInventory
from ..determination.object_access import AccessWay, FactAccess, FoundObject, FunctionAccess, ObjectAccess, ObjectKind
from .debuginfo import variable_text
from .inventory import Places, Program
from .manifest import scoped_functions
from .object_facts import Changes, Found, Listed
from .objects import Key, Objects, Thing, TooLarge

#: What to do with a followed program, or with None and the reason why it could not be followed.
Followed = Callable[[Objects | None, str], None]

#: Assembly outside functions that only makes a symbol visible, or not. ``<iostream>`` has one such line.
_VISIBLE = re.compile(r"\s*\.(?:globl|global|hidden)\s+[\w$.]+\s*")
_KINDS = {"variable": ObjectKind.VARIABLE, "local": ObjectKind.LOCAL, "heap": ObjectKind.HEAP, "library": ObjectKind.OUTSIDE}


@dataclass
class _Fact:
    contract: ComponentContract
    assumption: ExternalAssumption
    rows: list[Listed] = field(default_factory=list)
    #: The files with the ``main`` of each program. None stands for the whole build.
    programs: dict[str | None, None] = field(default_factory=dict)
    obstacles: dict[str, None] = field(default_factory=dict)
    objects: dict[FoundObject, None] = field(default_factory=dict)
    ways: dict[str, set[AccessWay]] = field(default_factory=lambda: defaultdict(set))
    reasons: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: The listed functions that make the fact true or end it.
    turning: set[str] = field(default_factory=set)
    around: set[str] = field(default_factory=set)
    called_outside: set[str] = field(default_factory=set)
    ran: bool = False

    def answer(self) -> FactAccess:
        if not self.obstacles and not self.ran:
            self.obstacles["no program that was looked at runs any function that keeps the fact"] = None
        if not self.obstacles and not self.objects:
            self.obstacles["no object was found that reaches the functions which keep the fact"] = None
        return FactAccess(
            self.contract.contract_id, self.assumption.assumption_id, self.assumption.content_sha256,
            tuple(sorted({row.key for row in self.rows})), tuple(sorted(name for name in self.programs if name is not None)),
            tuple(sorted(self.objects, key=lambda row: (row.kind, row.name, row.line or 0))),
            tuple(FunctionAccess(key, tuple(sorted(ways)), tuple(sorted(self.reasons[key])))
                  for key, ways in sorted(self.ways.items())),
            tuple(sorted(self.around)), tuple(sorted(self.called_outside)),
            tuple(self.obstacles))


def object_access(program: Program, graph: CallGraph, contracts: Sequence[ComponentContract], access_id: str,
                  target: str = "/target", *, also: Mapping[str, Followed] | None = None) -> ObjectAccess | None:
    """Who can change what the facts of these contracts speak of, or None if they state none.

    ``also`` has something to do with the result of each program, by the file with its ``main``, so that the
    program is followed only once. It needs what the functions read, too."""
    also = also or {}
    facts = list(_facts(contracts, graph))
    for path in sorted(program.incomplete):
        for fact in facts:
            fact.obstacles[f"{path} did not compile, so what it does is not known"] = None
    for main_path in dict.fromkeys([*(name for fact in facts for name in fact.programs), *also]):
        here = [fact for fact in facts if main_path in fact.programs and not fact.obstacles]
        more = also.get(main_path) if main_path is not None else None
        if not here and more is None:
            continue
        objects, reason = None, ""
        try:
            objects = follow(program, graph.inventory, main_path, {row.key for fact in here for row in fact.rows}, target,
                             reads=more is not None)
        except Unfollowed as error:
            reason = str(error)
            for fact in here:
                fact.obstacles[reason] = None
        else:
            _add(objects, graph.inventory, main_path, here, Names(objects, target))
        if more is not None:
            more(objects, reason)
    if not facts:
        return None
    return ObjectAccess(access_id, graph.inventory.ref, tuple(fact.answer() for fact in facts))


def _facts(contracts: Sequence[ComponentContract], graph: CallGraph) -> Iterator[_Fact]:
    known = {contract.contract_id: contract for contract in contracts}
    keys = {name: scoped_functions(contract, graph) for name, contract in known.items()}
    for contract in contracts:
        for assumption in contract.assumptions:
            if assumption.keepers is None:
                continue
            fact = _Fact(contract, assumption)
            for name in (contract.contract_id, *assumption.keepers.contracts):
                same = next((row for row in known[name].assumptions if row.assumption_id == assumption.assumption_id
                             and row.keepers is not None), None) if name in known else None
                if same is None or same.keepers is None:
                    fact.obstacles[f"contract {name}, whose functions keep the fact too, does not state it in this run"] = None
                    continue
                for program in known[name].programs:
                    fact.programs[program.main_path] = None
                    if not program.callers_checked:
                        fact.obstacles[f"the build does not have every file of program {program.program_id}"] = None
                found, missing = keys[name]
                for function_id in same.keepers.listed:
                    wording = same.keepers.worded(function_id)
                    if function_id in missing:
                        fact.obstacles[f"{function_id}: {missing[function_id]}"] = None
                    elif wording is not None and wording.object is not None:
                        fact.obstacles[f"{function_id} is not given the object, so its wording cannot be followed"] = None
                    elif (text := wording.lean_expr if wording is not None else same.lean_expr) is None:
                        fact.obstacles["the fact has no formal expression"] = None
                    else:
                        fact.rows.append(Listed(found[function_id], text))
                fact.turning |= {found[name] for name in (*same.keepers.established_by, *same.keepers.ended_by)
                                 if name in found}
            if not fact.programs:
                fact.programs[None] = None
            yield fact


class Unfollowed(ValueError):
    """Why the pointers of a program could not be followed."""


def follow(program: Program, inventory: SnapshotInventory, main_path: str | None, asked: Collection[str], target: str,
           *, reads: bool = False) -> Objects:
    """Follow every pointer in one program, or in the whole build if ``main_path`` is None."""
    where = "the build" if main_path is None else f"the program of {main_path}"
    mains: list[Key] | None = None
    if main_path is not None:
        mains = [program.by_key[row.key] for row in inventory.functions
                 if row.linkage_name == "main" and row.in_target and row.source_path == main_path]
        if not mains:
            raise Unfollowed(f"the build has no main in {main_path}")
    try:
        objects = Objects(program, asked, target, mains=mains, reads=reads)
        if doubt := _doubt(program, objects.units):
            raise Unfollowed(doubt)
        objects.solve()
    except TooLarge as error:
        raise Unfollowed(f"{where} is too large to follow every pointer in it: {error}") from error
    except RecursionError as error:
        raise Unfollowed(f"{where} has expressions that are nested too deeply") from error
    return objects


def _add(objects: Objects, inventory: SnapshotInventory, main_path: str | None, facts: Sequence[_Fact], names: Names) -> None:
    """Add what one program does to the facts."""
    where = "the build" if main_path is None else f"the program of {main_path}"
    changes = Changes(objects)
    running = {key for _, key in objects.instances}
    for fact in facts:
        rows = [row for row in fact.rows if row.key in running]
        try:
            found = changes.about(rows)
        except ValueError as error:
            fact.obstacles[f"the fact cannot be followed: {error}"] = None
            continue
        fact.ran |= bool(rows)
        listed = {row.key for row in rows}
        fact.around |= changes.order(listed, fact.turning, found.things)
        fact.called_outside |= objects.called_outside(listed)
        _note(fact, found, names)
        for key in found.unreached:
            fact.obstacles[f"in {where}, nothing is known about the object that {inventory_name(inventory, key)} gets"] = None


def inventory_name(inventory: SnapshotInventory, key: str) -> str:
    return next((row.qualified_name for row in inventory.functions if row.key == key), key)


def _note(fact: _Fact, found: Found, names: Names) -> None:
    for thing in found.things:
        fact.objects[names.object(thing)] = None
    for key, ways in found.changes.items():
        fact.ways[key] |= {AccessWay(way) for way in ways}
    for key, reasons in found.unclear.items():
        fact.ways[key].add(AccessWay.UNCLEAR)
        fact.reasons[key] |= {one_line(reason) for reason in reasons}


def _doubt(program: Program, units: Iterable[str]) -> str:
    """What nobody can see in the compiled code, or an empty text."""
    for unit in units:
        m = program.digests[unit].m
        if m.module_asm:
            lines = re.findall(r'^module asm "(.*)"', program.capture.units[unit].text(), re.MULTILINE)
            if not lines or any(not _VISIBLE.fullmatch(line) for line in lines):
                return f"{unit} has assembly code outside of any function"
        for name in m.aliases:
            if m.resolve(name) in m.globals_text and name not in m.internal_aliases:
                return f"{unit} gives a variable the second name {name}"
    return ""


class Names:
    def __init__(self, objects: Objects, target: str) -> None:
        self.program, self.homes, self.target = objects.program, objects.homes, PurePosixPath(target)
        self.variables: dict[str, str] = {}

    def object(self, thing: Thing) -> FoundObject:
        kind = _KINDS.get(thing.kind)
        if kind is None or thing.made is None or not thing.owner:
            return FoundObject(kind or ObjectKind.OUTSIDE, self.variable(thing.name), None)
        return FoundObject(kind, thing.owner, self.line(thing))

    def line(self, thing: Thing) -> int | None:
        """Where the object is made, if that is in the function itself and not in library code it uses."""
        made = thing.made
        key = thing.name.rpartition("#")[0]
        return None if made is None or key != thing.owner else self.number(key, made.line)

    def number(self, key: str, reference: int | None) -> int | None:
        """The line of code in this function, if it was not written elsewhere, such as in a header."""
        m = self.program.digests[self.homes[key][0]].m
        place, own = m.location(reference), m.location(m.function(self.homes[key][1]).dbg)
        return place[1] or None if place and own and posixpath.normpath(place[0]) == posixpath.normpath(own[0]) else None

    def variable(self, name: str) -> str:
        if name not in self.variables:
            m = next((d.m for d in self.program.digests.values() if d.m.defines_global(name)), None)
            self.variables[name] = name if m is None else variable_text(m, name, Places(m).scope)[0]
        return self.variables[name]


def one_line(reason: str) -> str:
    text = " ".join(reason.split())
    return "".join(ch if ch.isprintable() else "?" for ch in text)[:1000]
