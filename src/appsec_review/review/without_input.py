"""Weakness types that no answer about untrusted input can set aside.

"Can untrusted input get here?" is the wrong question for a certificate that isn't checked: the code does harm with any
input, or with none. So the reachability steps ask no model about these types. What the program's calls say still counts: if
nothing calls the function, the issue isn't vetted, whatever its type is. If every path to it only lacks a named fact, nobody
knows whether the code runs, so an issue of these types goes on, with the reason ``MISSING_FACT_KEPT``.

The second group is another matter. Whether a missing permission check does harm depends on who can make the code run, also
without sending any data. No step asks that yet, so these go on too, with a reason of their own that keeps them countable.

The numbers are those of CWE 4.20. A type stands here with its children, as far as they are about the same thing. Types
that input decides after all, such as cross-site request forgery (CWE-352), aren't here.
"""
from __future__ import annotations

from collections.abc import Iterable
from types import MappingProxyType

WRONG_ANYWAY = "wrong_whatever_the_input_is"
WHO_CAN_RUN_IT = "depends_on_who_can_run_it"
REASONS = (WRONG_ANYWAY, WHO_CAN_RUN_IT)        # of an issue with types from both groups, the first counts
#: Of an issue that would wait for a missing fact if its type weren't one of these. It stands beside one of the ``REASONS``.
MISSING_FACT_KEPT = "missing_fact_kept_for_type"

_GROUPS: tuple[tuple[str, str, tuple[int, ...]], ...] = (
    (WRONG_ANYWAY, "the other side of a connection isn't checked, so anyone on the way can take its place",
     (295, 296, 297, 298, 299, 300, 322, 370, 593, 599, 757)),
    (WRONG_ANYWAY, "encryption, hashing or signing that is missing, weak or used wrongly protects no data",
     (310, 320, 325, 326, 327, 328, 347, 353, 494, 759, 760, 780, 916, 924, 1240)),
    (WRONG_ANYWAY, "a value that has to be random can be guessed",
     (6, 323, 329, 330, 331, 332, 333, 334, 335, 336, 337, 338, 339, 340, 341, 342, 343, 344, 1204, 1241)),
    (WRONG_ANYWAY, "whoever has the program or its settings has the password or the key",
     (255, 258, 259, 321, 521, 798, 1391, 1392, 1393, 1394)),
    (WRONG_ANYWAY, "a secret is stored, sent or shown without protection",
     (5, 13, 256, 257, 260, 261, 311, 312, 313, 314, 315, 316, 317, 318, 319, 522, 523, 526, 531, 532, 540, 541, 549, 555,
      614, 615, 921, 922, 1428)),
    (WRONG_ANYWAY, "permissions, privileges or default settings give more than is needed",
     (9, 16, 219, 220, 250, 266, 269, 271, 272, 273, 275, 276, 277, 278, 279, 281, 377, 378, 379, 433, 453, 520, 527, 528, 529,
      530, 539, 552, 553, 556, 668, 732, 942, 1004, 1188, 1327)),
    (WRONG_ANYWAY, "a library or program is loaded from a place that somebody else can write to",
     (426, 427, 428)),
    (WHO_CAN_RUN_IT, "nobody checks who is asking, or whether they may",
     (264, 284, 285, 287, 288, 306, 419, 420, 422, 425, 603, 638, 862, 863, 926, 939, 1211, 1212, 1390)),
    (WHO_CAN_RUN_IT, "a debug, admin or hidden function is there to be used",
     (11, 215, 489, 506, 507, 508, 509, 510, 511, 512, 618, 749, 782, 912, 1242)),
)
# Weakness type: the group's reason, and why the type is in it.
WITHOUT_INPUT = MappingProxyType({f"CWE-{number}": (reason, why) for reason, why, numbers in _GROUPS for number in numbers})
#: Those of them where a password or key itself lies open. Whoever has the program or its data has it, whether the code runs
#: or not, so no path to such an issue is asked for at all.
SECRET_TYPES = frozenset({"CWE-256", "CWE-259", "CWE-312", "CWE-321", "CWE-522", "CWE-798"})
#: The lead family of the secret scanners.
SECRET_FAMILY = "secret"


def types_without_input(weaknesses: Iterable[str]) -> list[str]:
    """Those of an issue's weakness types that no answer about input can set aside."""
    return sorted({str(weakness).upper() for weakness in weaknesses} & WITHOUT_INPUT.keys())


def reason_without_input(weaknesses: Iterable[str]) -> str | None:
    """Why no model is asked about an issue with these weakness types. ``None``: it is asked."""
    found = {WITHOUT_INPUT[weakness][0] for weakness in types_without_input(weaknesses)}
    return next((reason for reason in REASONS if reason in found), None)


def is_secret(weaknesses: Iterable[str], family: str | None = None) -> bool:
    """Whether an issue is about a password or key that lies open, by its types or by the scanner that reported it."""
    return family == SECRET_FAMILY or not SECRET_TYPES.isdisjoint(types_without_input(weaknesses))


__all__ = ["MISSING_FACT_KEPT", "REASONS", "SECRET_FAMILY", "SECRET_TYPES", "WHO_CAN_RUN_IT", "WITHOUT_INPUT", "WRONG_ANYWAY",
           "is_secret", "reason_without_input", "types_without_input"]
