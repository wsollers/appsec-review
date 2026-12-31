"""Debug nodes are read once per text and shared, so a second read must give the same."""
from appsec_review.lean.extract.llir import Module

NODES = r'''!4 = distinct !DISubprogram(name: "operator\22\22_kö", scope: !7, line: 12, flags: DIFlagPrototyped, elements: !5)
!5 = !{!6, null, !8}
!6 = !{}
'''


def test_a_node_reads_the_same_each_time_and_in_each_module() -> None:
    first, second = Module(NODES), Module(NODES.replace("line: 12", "line: 13"))
    node = {"tag_": "DISubprogram", "name": 'operator""_kö', "scope": 7, "line": 12, "flags": "DIFlagPrototyped", "elements": 5}
    assert first.di(4) == node and second.di(4) == node | {"line": 13} and first.di(4) == node
    assert first.di(5) is None and first.di(None) is None and first.di(99) is None


def test_a_caller_may_change_the_list_it_got() -> None:
    module = Module(NODES)
    module.di_list(5).clear()
    assert module.di_list(5) == [6, None, 8]
    assert module.di_list(6) == [] and module.di_list(4) == []
