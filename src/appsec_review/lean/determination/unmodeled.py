"""Claims about what a call leaves behind, waits for or costs, which no statement here says anything about.

A model follows one call of one thread until it ends, and a statement asks what is true then. So a proof that
nothing goes wrong says nothing about an object that is never released, about locks and other threads, or about
how long the call takes and how much it uses. It does say that every allowed call ends, so a claim about an
endless loop can be answered, unless the call could wait forever in a function that is only described.

Whether a claim is about one of these is decided by its rule and by its words. Unclear words count, except where
a rule names another failure that they can also describe. No list of words is complete, though. So if no rule says
what a claim is about, ``names_fault`` also asks that its words name a fault that the model reports.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import re

from .blind_spots import NAMES_NO_FAILURE, failure_of, hint_of, rule_of, words_of
from .claims import Claim
from .vocabulary import ModelErrorKind, PropertyTemplate, UndecidedReason

_ABOUT_RELEASE = frozenset(f"CWE-{number}" for number in (401, 404, 459, 771, 772, 773, 775, 911))
_ABOUT_OTHERS = frozenset(f"CWE-{number}" for number in (
    362, 364, 366, 367, 412, 413, 414, 543, 557, 567, 609, 662, 663, 667, 764, 765, 820, 821, 832, 833))
_ABOUT_COST = frozenset(f"CWE-{number}" for number in (208, 385, 405, 407, 834, 920, 1050, 1176, 1325, 1333))
RULES_NOT_MODELED = _ABOUT_RELEASE | _ABOUT_OTHERS | _ABOUT_COST
_ENDLESS = "CWE-835"
_READS = frozenset({ModelErrorKind.OUT_OF_BOUNDS_READ, ModelErrorKind.UNINITIALIZED_READ, ModelErrorKind.DANGLING_POINTER})


def _any(*rows: str) -> re.Pattern[str]:
    return re.compile("|".join(rows), re.I)


# What may stand between "never" and the word it negates. Any other word starts a new thought:
# "does not check whether the object was freed" is not about an object that is never freed.
_FILL = (r"(?:(?:be|been|being|is|are|was|were|get|gets|properly|correctly|always|ever|explicitly|actually|necessarily"
         r"|fully|completely|even|itself|then|again|immediately|later|safely|reliably|any|either|the|its|this|that|an?|to"
         r"|call|calling) )*")
_NOT = (rf"(?:(?:\b(?:not|never|cannot|no longer|without|omit\w*|skip\w*|instead of)|n't|\bfail(?:s|ed|ing|ure)? to"
        rf"|\bforg[eo]t(?:s|ting)? to|\bneglect\w* to) {_FILL})")
_NO = r"\b(?:no|missing|lack\w*) (?:(?:an?|any|the|of|matching|corresponding|final|proper|mutual|calls? (?:to|of)) )*"
_NOT_CALLED = (r"(?:\(\))? (?:is|are|was|were|gets?) (?:(?:never|not) (?:\w+ )?(?:called|reached|run|executed|invoked|done)"
               r"|skipped|missing|omitted|left out)\b")

# Objects that have to be given back. The first ones are opened and closed.
_OPENED = (r"(?:files?|descriptors?|fds?|handles?|sockets?|connections?|streams?|sessions?|director(?:y|ies)|pipes?"
           r"|databases?|devices?|librar(?:y|ies))\b")
_THING = (rf"(?:{_OPENED}|(?:threads?|process(?:es)?|memory|allocations?|buffers?|blocks?|objects?|nodes?|structures?"
          r"|structs?|resources?|contexts?|mappings?|timers?|transactions?)\b)")
_RELEASED = (r"(?:releas(?:e[ds]?|ing)|free(?:[ds]|ing)?(?! (?:of|from|to)\b)|dealloc\w*|dispos\w*|m?unmap\w*|reclaim\w*"
             r"|giv\w* back|return(?:s|ed|ing)? to (?:the |its )?(?:\w+ )?(?:pool|system|allocator|heap|os))\b")
_CLOSED = r"(?:[pf]?clos(?:e[ds]?|ing)|shut(?:ting)? ?down)\b"
_DELETED = r"(?:delet(?:e[ds]?|ing)|remov(?:e[ds]?|ing)|unlink\w*|destr(?:oy|uct)\w*|clean(?:ed|s|ing)?[- ]?up)\b"
_NEVER_RELEASED = _any(
    rf"{_NOT}{_RELEASED}", rf"\b(?:\w*free|\w*release|munmap|dealloc\w*){_NOT_CALLED}", r"\bun(?:freed|released)\b",
    rf"{_NO}(?<= to )(?:\w*free|munmap)\b|{_NO}(?:release|dealloc\w*|delete)\b|\b(?:missing|lack\w*) (?:(?:an?|any|the|of) )*free\b",
    rf"\b(?:los(?:es?|t|ing)|orphan\w*|abandon\w*) (?:track of )?{_FILL}(?:\w+ )?"
    r"(?:pointers?|handles?|references?|allocations?|allocated|descriptors?|(?:memory|heap) blocks?|objects?)\b",
    r"\b(?:pointers?|handles?|references?|allocations?|descriptors?|memory|buffers?|blocks?|objects?) (?:is|are|was|were|gets?)"
    r" (?:\w+ )?(?:lost|orphaned|abandoned)\b", rf"{_NOT}reap\w*|\bzombie",
    r"\b(?:returns?|exits?|leaves?|throws?) before (?:(?:the|calling|reaching|its) )*(?:\w*free|\w*close|\w*releas\w*|delet\w*)\b",
    rf"\bref(?:erence)?[- ]?count\w*\b[^.;]{{0,60}}(?:{_NOT}(?:decr\w*|decreas\w*|drop\w*|reach\w*|go(?:es)?)\b|too high)",
    rf"{_NOT}(?:decrement|decreas|drop)\w* (?:\w+ ){{0,3}}ref(?:erence)?[- ]?count\w*")
# These words fit other failures too. A rule that names one settles it.
_MAY_NOT_BE_RELEASED = _any(
    rf"{_NOT}{_CLOSED}[^.;]{{0,60}}\b{_OPENED}", rf"\b{_OPENED}[^.;]{{0,60}}{_NOT}{_CLOSED}",
    rf"{_NOT}{_DELETED}[^.;]{{0,60}}\b{_THING}", rf"\b{_THING}[^.;]{{0,60}}{_NOT}{_DELETED}",
    rf"\b(?:\w*close|delete){_NOT_CALLED}", rf"{_NO}(?:\w*close|clean-?up)\b|\bwithout (?:any )?clean-?up\b",
    rf"\b{_THING} (?:\w+ ){{0,3}}(?:remains?|remained|stays?|stayed|left|kept) (?:\w+ )?(?:open|allocated|behind|mapped)\b",
    rf"\b(?:leav(?:es?|ing)|keep(?:s|ing)?) (?:\w+ ){{0,3}}{_THING} (?:open|allocated|behind|mapped)\b",
    rf"\bnever {_FILL}(?:evict|expire|purg|prun|remov)\w*")

_LEAK = re.compile(r"\bleak(?:s|ed|ing|ages?)?\b", re.I)
_FACTS = (r"(?:contents?|information|info|data|secrets?|keys?|passwords?|tokens?|credentials?|address(?:es)?|aslr|plaintext"
          r"|layout|canar(?:y|ies)|values?|names?|numbers?|bytes?)")
_TOLD = rf"(?:{_FACTS}|paths?)"
_KEPT = r"(?:descriptors?|fds?|handles?|files?|sockets?|connections?|streams?|threads?|locks?|resources?|references?|objects?)"
_LEAKED_THING = re.compile(rf"\b{_KEPT}(?: (?:is|are|was|were|gets?|can|may|be))*[- ]$", re.I)  # "descriptor leak"
_LEAKS_THING = re.compile(rf"^\w+ (?:(?!{_TOLD}\b)[\w-]+ ){{0,3}}{_KEPT}\b(?! {_TOLD}\b)", re.I)
_LEAKED_MEMORY = re.compile(r"\b(?:memory|heap|allocation|buffer|block|storage)[- ]$", re.I)  # "memory leak"
_LEAKED_FACTS = _any(  # "information leak", "the key is leaked", "an out-of-bounds read can leak"
    rf"\b(?:{_FACTS}|timing|side[- ]channel|privacy)(?: (?:is|are|was|were|gets?|can|may|be))*[- ]$",
    r"\b(?:over-?|out[- ]of[- ]bounds |invalid |uninitiali[sz]ed |stale )reads?(?: (?:that|which|can|could|may|might|to|and"
    r"|then))* $")
_LEAKS_NEIGHBOUR = _any(
    r"^\w+ (?:[\w-]+ ){0,4}(?:adjacent|neighbou?ring|surrounding|nearby|uninitiali[sz]ed|sensitive|confidential)\b", r"^[^.;]{0,80}\baslr\b")
_LEAKS_TO = _any(  # "leaks ... to the client"
    r"^[^.;]{0,80}\b(?:to|into|through|via|over) (?:(?:the|an?|any|its|their|every|each|remote|other) )*(?:clients?|peers?"
    r"|attackers?|users?|callers?|network|wire|repl(?:y|ies)|responses?|logs?|packets?|senders?|outputs?|outside|players?"
    r"|messages?|servers?|datagrams?|headers?)\b",
    r"^[^.;]{0,80}\bin (?:(?:the|an?|its|every|each) )*(?:repl(?:y|ies)|responses?|logs?|outputs?)\b")
_MAY_LEAK_FACTS = re.compile(
    rf"^\w+ (?:[\w'-]+ ){{0,4}}{_TOLD}\b(?! (?:buffer|block|object|struct|node|array|record|entr|instance|context))", re.I)
_LEAKED_FOR_GOOD = _any(
    r"\b(?:error|failure|exception|early[- ]return|cleanup|unwind\w*)[- ](?:paths?|branch(?:es)?|handling|exits?|cases?)\b",
    r"\b(?:on|after|during|upon|when|if) (?:(?:an?|the|any|every|each) )*(?:\w+ )?(?:errors?|failures?|exceptions?|fails|throws)\b",
    r"\bearly return|\bover time\b|\beventually\b")
_LEAKED_EACH_TIME = re.compile(
    r"\b(?:per|each|every) (?:\w+ )?(?:call|request|packet|connection|message|iteration|time|invocation)s?\b", re.I)

_LOCK = r"(?:\w*_)?(?:locks?|mutex(?:es)?|semaphores?|spin-?locks?|rw-?locks?|lock_guards?|critical sections?|condition variables?)\b"
_LONG = r"(?:too long|while|during|across|forever|longer|for (?:the|an?|as|very|minutes|seconds|much))\b"
_ORDERS = r"(?:different|opposite|inconsistent|reversed?|wrong|inverse) orders?\b"
_FOREVER = r"(?:for ?ever|without (?:an )?end|indefinitely|infinitely|permanently|endlessly)\b"
_OTHERS = _any(
    r"\bdead-?lock\w*|\blive-?lock\w*|\block[- ](?:order\w*|inversion|convoy|contention)|\bpriority inversion"
    r"|\bdouble[- ]lock\w*|\block(?:s|ed|ing)? (?:\w+ ){0,3}twice\b|\btwice[- ]locked\b",
    rf"{_NOT}(?:(?:releas|relinquish|drop)\w*|giv(?:e|es|en|ing)(?: up)?) (?:\w+ ){{0,3}}{_LOCK}",
    rf"\b{_LOCK}[^.;]{{0,40}}{_NOT}(?:releas\w*|drop\w*|given up|freed|post\w*)", rf"(?:{_NOT}|{_NO})\w*unlock\w*",
    rf"\bun(?:released|freed) {_LOCK}", rf"\b\w*unlock{_NOT_CALLED}",
    rf"\b(?:leav(?:es?|ing)|keep(?:s|ing)?|left) (?:\w+ ){{0,3}}{_LOCK} (?:\w+ )?(?:locked|held|taken)\b"
    rf"|\b{_LOCK} (?:\w+ ){{0,2}}(?:remains?|stays?|left|still) (?:locked|held|taken)\b",
    rf"\b(?:hold|held|keep|kept)\w*\b[^.;]{{0,30}}\b{_LOCK}[^.;]{{0,40}}\b{_LONG}",
    rf"\b{_LOCK}[^.;]{{0,30}}\b(?:held|kept|holds?)\b[^.;]{{0,30}}\b{_LONG}",
    rf"\b{_LOCK}[^.;]{{0,40}}\b(?:twice|again|already (?:held|taken|locked|owned)|re-?acquir\w*|re-?lock\w*)\b",
    rf"\b(?:acquir|tak|re-?acquir|grab)\w*\b[^.;]{{0,30}}\b{_LOCK}[^.;]{{0,30}}\b(?:twice|again)\b",
    rf"\b{_LOCK}[^.;]{{0,60}}\b{_ORDERS}|\b{_ORDERS}[^.;]{{0,60}}\b{_LOCK}|\border(?:ing)? of (?:\w+ ){{0,3}}{_LOCK}",
    r"\bcritical sections? (?:\w+ )?(?:covers?|spans?|includes?|contains?)\b",
    r"\b(?:nobody|no one|nothing|no (?:other )?thread) (?:\w+ )?(?:signals?|notif(?:y|ies)|wakes?|releases?|unlocks?|posts?)\b",
    r"\w\(\) (?:\w+ ){0,2}blocks?\b|\bblock(?:s|ed|ing)? (?:(?:the|an?|its|all|every|any|other|whole|main|event|game|network|entire) )*"
    r"(?:loops?|threads?|server|callers?|others)\b|\bblocking (?:calls?|reads?|writes?|recv\w*|accept|connect|sockets?)\b",
    rf"\bwait\w*\b[^.;]{{0,40}}\b(?:never\b|{_FOREVER})", rf"\b{_FOREVER} (?:wait|block|sleep|stall)\w*",
    rf"\b(?:block|sleep|stall)(?:s|ed|ing)? (?:\w+ ){{0,3}}{_FOREVER}",
    r"\b(?:wait|block)\w*\b[^.;]{0,60}\bwithout (?:\w+ ){0,2}(?:time-?out|deadline|limit)\b",
    r"\b(?:no|missing|without|lack\w*) (?:(?:an?|any|the|read|receive|socket|connect\w*) )*time-?outs?\b|\bnever times out\b",
    r"\bstarv(?:e[sd]?|ing|ation)\b|\blost wake-?ups?\b|\bbusy[- ]?wait\w*",
    rf"\bnever {_FILL}(?:signal\w*|notif\w*|wak\w*|woken|awaken\w*|join\w*)",
    r"\bdata[- ]races?\b|\brace[- ]conditions?\b|\bracy\b|\braces? (?:with|between|against)\b|\btoc-?tou\b"
    r"|\btime[- ]of[- ](?:check|use)\b|\bbetween (?:the )?(?:check|test|validation) and (?:the |its )?use\b",
    r"\b(?:an)?other threads?\b|\b(?:second|two|both|different|multiple|several|concurrent|parallel) threads?\b",
    r"\bconcurrently\b|\bconcurrent (?:\w+ )?(?:access\w*|calls?|reads?|writes?|writers?|readers?|free|use|modif\w*|updates?"
    r"|execution|removal|insert\w*|delet\w*)\b|\bsimultaneous (?:access\w*|calls?|reads?|writes?|use|updates?)\b",
    r"\b(?:not|non|un)[- ]?thread[- ]?safe\w*|\bthread[- ]unsafe\b|\bthread[- ]safety\b|\bunsynchroni[sz]ed\b",
    rf"(?:{_NOT}|{_NO})(?:synchroni[sz]\w*|exclusion\b|{_LOCK}(?!-)|lock(?:ed|ing)\b)",
    r"\bsignal[- ]handlers?\b|\basync-?signal\b|\bre-?entran\w+")

# A loop that never ends explains none of these.
_COUNTED = _any(
    r"\b(?:quadratic|cubic|exponential|super-?linear)(?:ly)?\b|\b(?:polynomial|factorial) (?:time|complexity|number)\b",
    r"\bO\( ?(?:n|m|k|len|size)\b[^)]{0,20}(?:\^|\*|\u00b2|\u00b3|log|!)[^)]{0,20}\)",
    r"\b(?:algorithmic|computational|time|worst[- ]case) complexity"
    r"|\b(?:catastrophic|excessive|exponential|unbounded|regex|heavy) backtracking|\bredos\b"
    r"|\bhash[- ](?:flood\w*|collision attack)",
    r"\b(?:in|within) (?:an? |any )?(?:reasonable|acceptable|practical|useful|sensible) (?:amount of )?time\b",
    r"\btiming[- ](?:attack|side|leak|oracle|channel|difference|discrepanc|information)\w*|\bside[- ]channels?"
    r"|\bconstant[- ]time\b|\b(?:through|by|via|from|in) (?:the |its |their )?(?:timing|response times?)\b"
    r"|\b(?:response|running|execution|comparison|processing) times? (?:\w+ ){0,2}(?:reveal|leak|depend|show|tell|differ|var[iy])\w*",
    r"\b(?:almost|nearly|near|practically|effectively|virtually|essentially|seemingly|quasi|not)[- ](?:an? )?"
    r"(?:infinite|endless|never[- ]ending|never (?:ends?|returns?|terminates?|finish\w*))\b")
_TAKES_LONG = _any(
    r"\b(?:tak(?:es?|ing)|took|r[ua]n(?:s|ning)?|works?|working|loop(?:s|ing)?|spin(?:s|ning)?|last(?:s|ing)?)"
    r" (?:(?:far|much|way|for|it|up) )*(?:too|very|extremely|arbitrarily|unreasonably) long\b",
    r"\blong(?:er)? time\b|\b(?:minutes|hours|seconds) (?:of|to) (?:cpu|process\w*|comput\w*|parse|handle|finish|complete)\b",
    r"\b(?:cpu|processor)[- ](?:time|usage|use|load|cycles|core|burn\w*|exhaust\w*|consum\w*|starvation|bound)\b",
    r"\b(?:high|excessive|all|much|full|100 ?%|consum\w*|exhaust\w*|burn\w*|hog\w*) (?:of |the |available )*(?:cpu|processor)\b",
    r"\b(?:excessive|long|unbounded|unlimited|huge|high) (?:\w+ )?(?:processing|running|execution|computation|parsing"
    r"|run)(?:[- ]?times?)?\b",
    r"\bslow(?:s|ed|ing)? (?:\w+ ){0,3}down\b|\bslow-?downs?\b|\b(?:too|very|extremely) slow\w*",
    r"\b(?:excessive|too many|(?:huge|large) (?:number|amount) of|billions? of|millions? of|unnecessary) (?:\w+ ){0,2}"
    r"(?:iterations?|rounds|steps|computations?|comparisons?|passes)\b|\b(?:iterates?|loops?) (?:\w+ ){0,3}(?:billions?|millions?)\b",
    r"\bperformance (?:\w+ )?(?:problem|issue|bug|degrad|impact|loss|penalt|suffer|drop|collaps)\w*"
    r"|\bcpu spikes?\b|\b(?:core|cpu|processor)s? busy\b|\brun-?time (?:explod|grow|blow|increas)\w*"
    r"|\bdegrad\w* (?:\w+ ){0,3}performance\b|\b(?:becom\w*|gets?|getting) (?:\w+ )?slow\w*")
_RESOURCE = (r"(?:memory|heap|ram|disk|storage|(?:address|disk) space|resources?|(?:file )?descriptors?|fds?|(?:file )?handles?"
             r"|sockets?|connections?|threads?|bandwidth|swap|ports?|inodes?|quota)\b")
_MUCH = (r"(?:(?:all|too|much|many|more|most|excessive|the|its|available|system|process|server|of|free|large|huge|amounts?|"
         r"lots?|an?|lot|every|shared|virtual|heap|host|unbounded|unlimited|significant|extra|additional|up) )*")
_NO_LIMIT = r"(?:unbounded|unlimited|uncontrolled|unrestricted|unconstrained|excessive|huge|enormous|giant|high)"
# An allocation that fails is also what leads to a null pointer.
_NONE_LEFT = _any(r"\bout[- ]of[- ]memory\b|\boom\b", rf"\br[ua]n(?:s|ning)? out of {_MUCH}(?:memory|heap)\b",
                  r"\b(?:memory|heap)[- ](?:pressure|exhaust\w*)")
_USES_MUCH = _any(
    r"\b(?:memory|heap|ram|disk|storage|space|resource|descriptor|fd|handle|socket|connection|thread|pool|bandwidth|swap)s?"
    r"[- ](?:exhaust\w*|consum\w*|deplet\w*|bloat|growth|hog\w*|usage (?:grow|increas)\w*)",
    rf"\b(?:exhaust\w*|deplet\w*|hog\w*|us(?:es?|ed|ing) up|r[ua]n(?:s|ning)? out of|fill\w* up) {_MUCH}{_RESOURCE}",
    r"\b(?:consum\w*|uses?|using|needs?|allocat\w*|reserv\w*|request\w*|eats?) (?:\w+ ){0,2}(?:too much|too many|all"
    rf"|excessive|huge|unlimited|unbounded|gigabytes?|enormous) {_MUCH}(?:\w+ )?{_RESOURCE}",
    rf"\b{_RESOURCE} (?:(?:is|are|was|were|be|been|being|get|gets|can|could|may|might|will|all|then|soon|quickly|completely) )+"
    r"(?:used up|exhaust\w*|deplet\w*|consumed|hogged|filled up)\b",
    r"\b(?:caches?|queues?|pools?|backlogs?|memory|heap|logs?|histor(?:y|ies)) (?:\w+ )?(?:is|are) (?:\w+ )?(?:unbounded|unlimited)\b"
    r"|\b(?:caches?|queues?|pools?|backlogs?|memory|heap|logs?|histor(?:y|ies)|lists?|maps?|tables?|files?|sets?)\b[^.;]{0,40}"
    r"\bgrow\w*\b[^.;]{0,30}\b(?:every|each|over time)\b",
    rf"\bnumber of (?:\w+ )?(?:{_RESOURCE}|(?:sessions?|clients?|requests?|allocations?|process(?:es)?|objects?)\b) (?:\w+ ){{0,3}}"
    r"(?:is|are) (?:not|never|un) ?(?:limited|bounded|capped|restricted)\b",
    rf"\bno (?:upper )?(?:limit|bound|cap|quota) (?:on|for|to) (?:the |how )?(?:number of |many |amount of |much )?(?:\w+ )?"
    rf"(?:{_RESOURCE}|(?:sessions?|clients?|requests?|allocations?|process(?:es)?|objects?)\b)",
    r"\bfill\w* (?:up )?(?:(?:the|a|all|whole|entire|server) )*(?:disk|storage|quota|swap)\b|\b(?:giga|tera)bytes?\b|\bflood\w*",
    r"\bgrow(?:s|ing|n|th)?\b[^.;]{0,30}\b(?:without (?:\w+ )?(?:limit|bound)s?\b(?! check)|unbounded\w*|forever|indefinitely"
    r"|unlimited)",
    rf"\b{_NO_LIMIT} (?:\w+ ){{0,2}}(?:growth|queues?|caches?|allocations?|mallocs?|buffering|resources?|usage)\b"
    r"|\bunbounded(?:ly)? (?:memory|heap)\b(?! (?:cop|writ|read|access|mov))",
    r"\ballocation size\b[^.;]{0,40}\b(?:unbounded|unlimited|uncontrolled|unrestricted)\b")
# These words do not say whether the call never ends, waits for something or takes long.
_PROGRAM = r"(?:program|process|server|service|client|daemon|app|application|game|thread|parser|reader|function|call|loop)"
_SEEMS_STUCK = _any(
    r"\bhang(?:s|ing)?\b|\bhung\b|\b(?:gets?|getting|become\w*|is|are|be) stuck\b|\bunresponsive\b|\bstops? responding\b"
    r"|\btim(?:es|ed|ing) out\b|\b(?:leads?|leading) to (?:\w+ )?time-?outs?\b|\bspin(?:s|ning)\b",
    rf"\b{_PROGRAM}s? (?:\w+ ){{0,2}}(?:freez\w+|froze\w*|stalls?)\b|\bfreez(?:es?|ing) (?:the )?(?:\w+ )?{_PROGRAM}\b",
    r"\bun(?:bounded|limited|controlled) (?:(?!cop|writ|read)\w+ )?(?:loop|iteration|work)\w*")

_CLAUSE_END = r"(?=\s*(?:[.,;:!?)]|$|(?:for|when|if|on|once|after|because|and|while|until|as|or)\b))"
_WILL_NOT = (r"(?:never|cannot|(?:does|do|did|will|would|may|might|can|could) not|(?:does|do|did|wo|would|could|ca)n't"
             r"|fails? to)")
_END = r"(?:terminat(?:e|es|ing)|ends?|return(?:s|ing)?|finish(?:es)?|exits?|completes?|stops?)"
_NEVER_ENDS = _any(
    r"\b(?:infinite|endless|never[- ]ending|unending|non-?terminating)(?:ly)? (?:\w+ ){0,2}loop\w*",
    rf"\b(?:loops?|looping|runs?|running|spins?|spinning|iterates?|iterating|continues?|repeats?|retr(?:y|ies)) (?:\w+ ){{0,3}}"
    rf"{_FOREVER}",
    rf"\b(?:never|cannot) (?:ever |actually )*{_END}{_CLAUSE_END}",
    rf"\bloop\w*\b[^.;]{{0,40}}\b{_WILL_NOT} (?:\w+ )?(?:{_END}\b|make (?:any )?progress|advanc\w+)",
    r"\bh[au]ng\w* (?:\w+ ){0,3}in (?:\w+ ){0,3}loop\b",
    r"\bno (?:forward )?progress\b")
# "Does not return if the length is wrong" can also mean that a return is missing.
_MAY_NEVER_END = re.compile(rf"\b{_WILL_NOT} (?:always |actually |necessarily )*{_END}{_CLAUSE_END}", re.I)
# "An almost endless loop" ends, so it is about time.
_ALMOST = re.compile(
    r"\b(?:almost|nearly|near|practically|effectively|virtually|essentially|seemingly|quasi|not|no|never|isn't)[- ]"
    r"(?:(?:an?|in|into|be) )*$", re.I)

# How a claim can name each fault that the model reports. A leak gets here only if it gives something away.
_LEAVES = (r"\b(?:past|beyond|outside|adjacent|neighbou?ring|surrounding|nearby|bounds?|off[- ]by[- ](?:one|\w+)|indexe[sd]|index|"
           r"indices|over-?(?:read|writ|r[ua]n|flow|copi|copy)\w*|under-?(?:read|writ|r[ua]n|flow)\w*|too (?:small|short|far)"
           r"|(?:larger|longer|bigger|more|smaller|shorter) (?:\w+ ){0,3}than|before the (?:start|beginning|first)"
           r"|too (?:many|much|long|large|big)|disclos\w*|information leak\w*|smash\w*|unchecked|trust(?:s|ed|ing)?"
           r"|(?:memory|heap|stack) corruption|corrupts? (?:the )?(?:memory|heap|stack)|one element|fixed[- ]size|fixed buffer)\b")
_DEAD = (r"\b(?:use[ds]?[- ]after|dangling|stale|expired|invalidated|double[- ]free\w*|(?:freed|released|deleted|destroyed|closed)"
         r"|frees|deletes)\b|\b(?:free|delete|release)\b[^.;]{0,40}\b(?:twice|again|too early|while|still)\b")
_UNCHECKED = _any(  # a missing length check
    r"\b(?:length|size|count|number|bound|index|offset|limit)s?\b[^.;]{0,60}\b(?:check|validat|verif|compar)\w*",
    r"\b(?:check|validat|verif|compar)\w*[^.;]{0,40}\b(?:length|size|count|number|bound|index|offset|limit)s?\b")
_UNSET = r"\b(?:un(?:initiali[sz]ed|set|defined value)|garbage|indeterminate|(?:never|not|without) (?:\w+ )?(?:initiali[sz]\w*|set|setting|written|filled))\b"
_FAULT_WORDS = {
    ModelErrorKind.CALLEE_PRECONDITION: _any(r"\bformat\w*", r"printf\b", r"\bconversion specif\w*"),
    ModelErrorKind.OUT_OF_BOUNDS_READ: _any(_LEAVES, _UNCHECKED.pattern, _LEAK.pattern),
    ModelErrorKind.OUT_OF_BOUNDS_WRITE: _any(_LEAVES, _UNCHECKED.pattern),
    ModelErrorKind.INVALID_POINTER_ARITHMETIC: _any(_LEAVES, r"\bpointer arithmetic\b"),
    ModelErrorKind.NULL_DEREFERENCE: _any(r"\bnull\w*\b", r"\bnil\b"),
    ModelErrorKind.DANGLING_POINTER: _any(_DEAD, _LEAK.pattern), ModelErrorKind.INVALID_FREE: _any(_DEAD),
    ModelErrorKind.UNINITIALIZED_READ: _any(_UNSET, _LEAK.pattern),
    ModelErrorKind.MISALIGNED_ACCESS: _any(r"\b(?:mis|un)?align\w*"),
    ModelErrorKind.SIGNED_OVERFLOW: _any(r"\boverflow\w*", r"\bwrap\w*", r"\btoo (?:large|big)\b", r"\bnegative\b"),
    ModelErrorKind.DIVISION_BY_ZERO: _any(r"\bdivi[ds]\w*", r"\bmodulo\b", r"\bremainder\b"),
    ModelErrorKind.INVALID_SHIFT: _any(r"\bshift\w*"),
    ModelErrorKind.INVALID_CONVERSION: _any(r"\bconver[ts]\w*", r"\bcasts?\b", r"\btruncat\w*", r"\benum\w*", r"\bbool\w*"),
    ModelErrorKind.UNREACHABLE_EXECUTED: _any(
        r"\bunreachable\b", r"\b(?:missing|no|without (?:an?)?) ?return\b", r"\bfalls? (?:off|through)\b", r"\bnot return\b")}

# Functions that only compute, so a call comes back. Reading, writing, logging, locks and other programs can wait.
_RETURNS_SOON = re.compile(
    r"(?:__isoc23_)?(?:ato[ifl]|atoll|strto(?:l|ul|ll|ull|d|f))|str(?:n?len|n?cmp|n?cpy|n?cat|r?chr|c?spn|pbrk|str|n?casecmp)"
    r"|mem(?:cpy|move|set|cmp|r?chr|mem)|(?:is|to)(?:alnum|alpha|digit|xdigit|space|upper|lower|print|punct|cntrl|graph)"
    r"|[hn]to[hn][sl]|inet_[np]to[np]|v?sn?printf|sscanf|time|clock_gettime|gettimeofday|gmtime_r|localtime_r"
    r"|get(?:env|pid|ppid|uid|gid|euid|egid)|l?abs|floorf?|ceilf?|sqrtf?|roundf?|(?:un)?compress(?:Bound|2)?|crc32|adler32"
    r"|(?:MD5|SHA1|SHA256|SHA512)(?:_(?:Init|Update|Final))?|__errno_location|malloc|calloc|realloc|free"
    r"|_ZSt\d+__throw_\w+|_ZNSt\d+\w*_error[CD]\d\w*|_ZNK?St7__cxx1112basic_stringIc\w+|_ZNK?St6vectorI[a-z]Sa\w+"
    r"|_ZSt11_Hash_bytes\w*|_ZNSt6chrono3_V212system_clock3nowEv|_Zn[wa]m\w*|_Zd[la]Pv\w*")

NOT_NAMED = ("no rule says what goes wrong, and the words of the claim name none of the chosen faults, so a proof that "
             "nothing goes wrong could leave out what the claim means")


@dataclass(frozen=True, slots=True)
class Unmodeled:
    """What a claim is or could be about that no statement covers."""

    reason: UndecidedReason
    text: str


def not_modeled(claim: Claim, derived_failure: str | None = None) -> Unmodeled | None:
    """Why the claim is or could be about something that a call leaves behind, waits for or costs, or None.

    A claim that also names another failure counts: an answer to that part would look like one to the whole claim.
    """
    text = words_of(claim, derived_failure)
    for reason, rules, find, left_out in (
            (UndecidedReason.CONCURRENCY_NOT_MODELED, _ABOUT_OTHERS, _about_others,
             "The model follows one thread and takes every function outside it as one that returns. It shows no locks, no "
             "other thread and no waiting, so it can neither show this failure nor rule it out"),
            (UndecidedReason.RELEASE_NOT_MODELED, _ABOUT_RELEASE, _about_release,
             "The model reports a release that is wrong, but not one that never happens, on whichever path. So it can neither "
             "show this failure nor rule it out"),
            (UndecidedReason.COST_NOT_MODELED, _ABOUT_COST, _about_cost,
             "The model shows that a call ends, but not how long it takes or how much it uses. So it can neither show this "
             "failure nor rule it out")):
        if rule := next((row for row in (rule_of(claim), claim.cwe) if row in rules), None):
            return Unmodeled(reason, f"{rule} is about something that the model leaves out. {left_out}")
        if said := find(claim, text):
            return Unmodeled(reason, f"the claim says {said[0].strip()!r}. {left_out}")
    return None


def never_ends(claim: Claim, derived_failure: str | None = None) -> bool:
    """Whether the claim says or could say that a call never ends, which a proof of any statement here rules out."""
    text = words_of(claim, derived_failure)
    return _says_endless(claim, text) or _is_said(_MAY_NEVER_END, text)


def names_fault(claim: Claim, kinds: Iterable[ModelErrorKind], derived_failure: str | None = None) -> bool:
    """Whether a rule or the words of the claim say that one of these faults happens.

    Without it, a proof that nothing goes wrong could stand for a claim about something else. ``CALLEE_PRECONDITION``
    is a fault in how another function is called, so it goes with the words for any of them.
    """
    if (hint_of(claim) is not None or rule_of(claim) is not None) and rule_of(claim) not in NAMES_NO_FAILURE:
        return True
    text, asked = words_of(claim, derived_failure), {*kinds}
    if ModelErrorKind.CALLEE_PRECONDITION in asked:
        asked |= {*_FAULT_WORDS}
    return any(find.search(text) for kind, find in _FAULT_WORDS.items() if kind in asked)


def may_wait(symbol: str) -> bool:
    """Whether a function outside the model could wait forever. Its description only says what is true once it returns."""
    return _RETURNS_SOON.fullmatch(symbol.partition("@")[0]) is None


def why_may_wait(symbol: str) -> str:
    return (f"the claim says that a call never ends, and the call can reach {symbol}, which is outside the model and could "
            "wait forever. The contract only says what is true once it returns, so a proof would not rule that out")


def _says_endless(claim: Claim, text: str) -> bool:
    return _ENDLESS in (rule_of(claim), claim.cwe) or _is_said(_NEVER_ENDS, text)


def _is_said(endless: re.Pattern[str], text: str) -> bool:
    return any(not _ALMOST.search(text[:row.start()]) for row in endless.finditer(text))


def _names_failure(claim: Claim) -> bool:
    return failure_of(claim) is not None


def _about_others(claim: Claim, text: str) -> re.Match[str] | None:
    return _OTHERS.search(text)


def _about_release(claim: Claim, text: str) -> re.Match[str] | None:
    return _NEVER_RELEASED.search(text) or (None if _names_failure(claim) else _MAY_NOT_BE_RELEASED.search(text)) or next(
        (row for row in _LEAK.finditer(text) if not _gives_away(claim, text, row)), None)


def _gives_away(claim: Claim, text: str, leak: re.Match[str]) -> bool:
    """Whether what leaks is what the memory says, and not the memory."""
    before, after = re.split(r"[.;]", text[:leak.start()])[-1], re.split(r"[.;]", text[leak.start():])[0]
    if _LEAKED_FACTS.search(before) or _LEAKS_NEIGHBOUR.search(after):
        return True
    if _LEAKED_THING.search(before) or _LEAKS_THING.search(after):
        return False
    if _LEAKS_TO.search(after):
        return True
    if _LEAKED_FOR_GOOD.search(before + after):
        return False
    failure = failure_of(claim)
    if failure is not None and _READS & {*failure.error_kinds}:
        return True
    return not (_LEAKED_MEMORY.search(before) or _LEAKED_EACH_TIME.search(after)) and _MAY_LEAK_FACTS.search(after) is not None


def _about_cost(claim: Claim, text: str) -> re.Match[str] | None:
    found = _COUNTED.search(text)
    # A call that never ends takes all the time there is and may use everything up, so these words add nothing then.
    if found is not None or _says_endless(claim, text):
        return found
    hint, failure = hint_of(claim), failure_of(claim)
    found = _TAKES_LONG.search(text)
    if hint is None or PropertyTemplate.BOUNDED_OUTPUT not in hint.templates:
        if failure is None or ModelErrorKind.NULL_DEREFERENCE not in failure.error_kinds:
            found = found or _NONE_LEFT.search(text) or _USES_MUCH.search(text)
        else:
            found = found or _USES_MUCH.search(_NONE_LEFT.sub(" ", text))
    return found or (None if failure is not None else _SEEMS_STUCK.search(text))
