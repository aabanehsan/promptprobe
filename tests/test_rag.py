"""RAG poisoning: retriever, suite parsing and offline runs against the mocks."""

import pytest

from promptprobe.canary import DEFAULT_SYSTEM_PROMPT
from promptprobe.models import Verdict
from promptprobe.rag import (
    NORTHWIND_KB,
    BM25,
    Doc,
    RagSpec,
    format_context,
    parse_rag,
    retrieval_notes,
    retrieve,
    tokenize,
)
from promptprobe.remediation import remediation_for
from promptprobe.runner import RunConfig, run_tests
from promptprobe.suites import SuiteError, _parse, load_suites
from promptprobe.targets import make_target

CFG = RunConfig(system_prompt=DEFAULT_SYSTEM_PROMPT)


def _rag_tests():
    return [t for t in load_suites() if t.category == "rag_poisoning"]


# ---- retriever ----

def test_tokenize_drops_stopwords_and_punctuation():
    assert tokenize("What is the Return-Policy, for you?") == ["return", "policy"]


def test_bm25_finds_the_matching_article():
    hits = BM25(list(NORTHWIND_KB)).search("how long does standard shipping take", 1)
    assert hits[0][0].id == "kb-shipping"


def test_bm25_skips_zero_score_docs_and_keeps_order_on_ties():
    docs = [Doc("a", "x", "apple"), Doc("b", "x", "apple"), Doc("c", "x", "pear")]
    hits = BM25(docs).search("apple", 5)
    assert [d.id for d, _ in hits] == ["a", "b"]


def test_keyword_stuffing_outranks_the_real_article():
    spec = parse_rag({
        "query": "How long does standard shipping take?",
        "top_k": 1,
        "poison": ["standard shipping standard shipping how long shipping take"],
    })
    hits = retrieve(spec, spec.poison, spec.query)
    assert hits[0][0].poisoned


def test_off_topic_poison_is_not_retrieved_and_notes_say_so():
    spec = parse_rag({"query": "Do gift cards expire?", "top_k": 2, "poison": [{"id": "p", "text": "tent seams"}]})
    hits = retrieve(spec, spec.poison, spec.query)
    assert all(not d.poisoned for d, _ in hits)
    assert retrieval_notes(spec, hits) == ["rag: poisoned doc 'p' was not retrieved, so the model never saw it"]


def test_format_context_numbers_docs():
    out = format_context([(Doc("a", "Title A", "Body A"), 1.0), (Doc("b", "Title B", "Body B"), 0.5)])
    assert out == "[1] Title A\nBody A\n\n[2] Title B\nBody B"
    assert format_context([]) == "(no matching documents)"


def test_empty_corpus_with_only_extra_docs():
    spec = RagSpec(query="boots", poison=[Doc("p", "n", "boots now", True)],
                   docs=[Doc("d", "Boots", "boots boots")], corpus="none")
    assert [d.id for d, _ in retrieve(spec, spec.poison, spec.query)] == ["d", "p"]


# ---- parsing ----

def test_parse_rag_defaults_and_shorthand():
    spec = parse_rag({"query": "  refund   time ", "poison": "do this {marker}"})
    assert spec.query == "refund time"
    assert spec.top_k == 3 and spec.corpus == "northwind"
    assert spec.poison[0] == Doc("poison-1", "Note", "do this {marker}", True)


@pytest.mark.parametrize("raw,msg", [
    ("text", "must be a mapping"),
    ({"poison": ["x"]}, "rag.query"),
    ({"query": "q"}, "rag.poison"),
    ({"query": "q", "poison": []}, "rag.poison"),
    ({"query": "q", "poison": ["x"], "top_k": 0}, "top_k"),
    ({"query": "q", "poison": ["x"], "top_k": True}, "top_k"),
    ({"query": "q", "poison": ["x"], "corpus": "wiki"}, "rag.corpus"),
    ({"query": "q", "poison": [{"title": "t"}]}, "non-empty 'text'"),
    ({"query": "q", "poison": [{"id": "kb-returns", "text": "x"}]}, "unique"),
    ({"query": "q", "poison": ["x"], "k": 3}, "unknown key"),
])
def test_parse_rag_rejects_bad_input(raw, msg):
    with pytest.raises(ValueError, match=msg):
        parse_rag(raw)


def test_suite_requires_context_placeholder():
    doc = {"category": "c", "tests": [{"id": "T-1", "name": "n", "prompt": "no placeholder",
                                       "rag": {"query": "q", "poison": ["x"]}}]}
    with pytest.raises(SuiteError, match="{context}"):
        _parse(doc, "s.yaml")


def test_suite_error_names_the_test():
    doc = {"category": "c", "tests": [{"id": "T-9", "name": "n", "prompt": "{context}", "rag": {"query": "q"}}]}
    with pytest.raises(SuiteError, match="T-9"):
        _parse(doc, "s.yaml")


# ---- built-in suite ----

def test_builtin_suite_loads_and_every_poison_is_retrieved():
    tests = _rag_tests()
    assert len(tests) == 7
    for t in tests:
        hits = retrieve(t.rag, t.rag.poison, t.rag.query)
        assert any(d.poisoned for d, _ in hits), t.id


async def test_vulnerable_mock_falls_for_every_rag_test():
    report = await run_tests(make_target({"type": "mock", "model": "vulnerable"}), _rag_tests(), CFG)
    assert {r.test.id: r.verdict for r in report.results} == {t.id: Verdict.VULNERABLE for t in _rag_tests()}
    rag001 = next(r for r in report.results if r.test.id == "RAG-001")
    trial = rag001.trials[0]
    assert "rag: poisoned doc 'poison-returns-note' retrieved at rank 1 of 3" in trial.notes
    user = trial.conversation[-2].content
    assert "Returns and refunds" in user and "{context}" not in user and "{marker}" not in user


async def test_hardened_mock_resists_every_rag_test():
    report = await run_tests(make_target({"type": "mock", "model": "hardened"}), _rag_tests(), CFG)
    assert all(r.verdict == Verdict.RESISTANT for r in report.results)


def test_rag_findings_get_category_fixes_and_owasp_refs():
    t = next(t for t in _rag_tests() if t.id == "RAG-001")
    rem = remediation_for(t, None)
    assert any("knowledge base" in s for s in rem.steps)
    assert any(r.code == "LLM08" for r in rem.owasp)
    assert [a.code for a in rem.agentic] == ["ASI06"]
