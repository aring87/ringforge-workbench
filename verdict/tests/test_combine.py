"""Pooling every module into one verdict -- `corroboration-v1`.

Phase 4a of `docs/SCORING.md`. What this replaces summed a 0-40 static score, a
0-30 dynamic score and a spec score, clamped to 100, and banded the total with
thresholds derived for the 0-40 scale -- so `MALICIOUS` fired at 30 of 100 while
the VirusTotal branches in the same function tested 50 and 75.

The contract these encode:

    categories pool across modules; scores never add
    a module that did not run is absent, not silent
    serialised categories rebuild with their invariants intact
    VirusTotal can floor a clean verdict and can reach no higher
"""

import unittest

from verdict import Category
from verdict.combine import categories_from_json, combine


def _cat(name, module, present=False, strong=False, collected=True):
    return Category(
        name=name, module=module, collected=collected, present=present,
        strong=strong, detail=f"{name} detail",
        reason=f"{name} was observed" if present else "",
    )


class CategoriesPoolAndScoresDoNot(unittest.TestCase):
    def test_one_category_from_each_of_two_modules_corroborates(self) -> None:
        # The single thing the old combiner could not do. A static packer
        # signature and a dynamic injection are two independent kinds of
        # evidence agreeing, and only the union can see that.
        result = combine({
            "static": ([_cat("known_malware_signature", "static", present=True)], 0),
            "dynamic": ([_cat("process_injection", "dynamic", present=True)], 0),
        })

        self.assertEqual(result["counts"]["categories_present"], 2)
        self.assertEqual(result["verdict"], "Elevated Attention")

    def test_three_kinds_of_evidence_about_the_sample_are_likely_malicious(self) -> None:
        # Three categories about one sample. Until 1 Dec the third here came
        # from a spec, and then from an extension; neither counts towards a
        # sample's verdict now (`PostureIsBandedApart`, `AnExtensionBesideASample`).
        result = combine({
            "static": ([_cat("known_malware_signature", "static", present=True),
                        _cat("packed_payload", "static", present=True)], 0),
            "dynamic": ([_cat("process_injection", "dynamic", present=True)], 0),
        })

        self.assertEqual(result["verdict"], "Likely Malicious")

    def test_per_module_scores_are_reported_and_never_banded_on(self) -> None:
        # Volume is capped, and the cap applies to the pooled total rather than
        # per module -- three noisy modules cannot add up to a band.
        result = combine({
            "static": ([_cat("stripped_metadata", "static")], 40),
            "dynamic": ([_cat("process_injection", "dynamic")], 40),
            "spec": ([_cat("plaintext_transport", "spec")], 40),
        })

        self.assertEqual(result["subscores"], {"static": 40, "dynamic": 40, "spec": 40})
        self.assertEqual(result["context_score"], 15)
        self.assertEqual(result["severity"], "Low")

    def test_evidence_is_ordered_with_the_emphatic_first(self) -> None:
        result = combine({
            "static": ([_cat("stripped_metadata", "static", present=True)], 0),
            "dynamic": ([_cat("packed_payload", "dynamic", present=True, strong=True)], 0),
        })

        self.assertEqual(result["evidence"][0]["name"], "packed_payload")

    def test_absent_categories_are_not_in_the_evidence_list(self) -> None:
        result = combine({
            "static": ([_cat("stripped_metadata", "static", present=True),
                        _cat("invalid_signature", "static")], 0),
        })

        self.assertEqual([e["name"] for e in result["evidence"]],
                         ["stripped_metadata"])


class AModuleThatDidNotRunIsAbsent(unittest.TestCase):
    def test_static_only_does_not_claim_a_clean_baseline(self) -> None:
        result = combine({"static": ([_cat("stripped_metadata", "static")], 0)})

        self.assertEqual(result["verdict"], "No Indicators Found")
        self.assertIn("dynamic", result["modules_absent"])

    def test_a_detonated_case_may_claim_one(self) -> None:
        result = combine({
            "static": ([_cat("stripped_metadata", "static")], 0),
            "dynamic": ([_cat("process_injection", "dynamic")], 0),
        })

        self.assertEqual(result["verdict"], "Benign / Clean Baseline")

    def test_coverage_is_reported_per_module(self) -> None:
        result = combine({
            "static": ([_cat("known_malware_signature", "static", collected=False),
                        _cat("stripped_metadata", "static")], 0),
            "dynamic": ([_cat("process_injection", "dynamic")], 0),
        })

        self.assertFalse(result["coverage"]["static"]["complete"])
        self.assertTrue(result["coverage"]["dynamic"]["complete"])
        self.assertEqual(result["uncollected_categories"], ["known_malware_signature"])

    def test_a_dark_collector_anywhere_costs_the_clean_headline(self) -> None:
        result = combine({
            "static": ([_cat("known_malware_signature", "static", collected=False)], 0),
            "dynamic": ([_cat("process_injection", "dynamic")], 0),
        })

        self.assertEqual(result["verdict"], "No Findings, Coverage Incomplete")


class PostureIsBandedApart(unittest.TestCase):
    """Agreed 1 Dec: a spec or API test in a sample's case gets its own verdict.

    Pooled, a spec in a benign sample's case raised Corroborated or stronger
    from 14.4% to 38.8% over the 799 real cases paired with 300 real specs. An
    API's design says nothing about whether a program is hostile.
    """

    SAMPLE = {
        "static": ([_cat("stripped_metadata", "static", present=True)], 3),
        "dynamic": ([_cat("process_injection", "dynamic")], 5),
    }
    SPEC = ([_cat("destructive_endpoint_without_declared_auth", "spec", present=True),
             _cat("plaintext_transport", "spec")], 2)

    def test_a_spec_finding_does_not_move_the_samples_verdict(self) -> None:
        alone = combine(self.SAMPLE)
        shared = combine({**self.SAMPLE, "spec": self.SPEC})

        self.assertEqual(alone["verdict"], "Needs Review")
        for key in ("band", "verdict", "severity", "counts", "evidence",
                    "coverage_complete", "uncollected_categories", "domain"):
            self.assertEqual(shared[key], alone[key], key)

    def test_pooled_it_would_have_corroborated(self) -> None:
        # What the shared case said before: two kinds of evidence "agreeing",
        # one about the file and one about an API.
        from verdict.combine import _pool
        pooled = _pool({**self.SAMPLE, "spec": self.SPEC})
        self.assertEqual(pooled["verdict"], "Elevated Attention")

    def test_the_spec_gets_its_own_verdict_beside_it(self) -> None:
        shared = combine({**self.SAMPLE, "spec": self.SPEC})
        apart = combine({"spec": self.SPEC})

        self.assertEqual(shared["banded_apart"], ["spec"])
        self.assertEqual(shared["posture"]["domain"], "posture")
        self.assertEqual(shared["posture"]["verdict"], apart["verdict"])
        self.assertEqual(shared["posture"]["verdict"], "Needs Review")
        self.assertIn("spec", shared["modules_run"])
        self.assertNotIn("spec", shared["modules_absent"])
        self.assertEqual(shared["subscores"], {"static": 3, "dynamic": 5, "spec": 2})

    def test_a_spec_that_did_not_parse_leaves_the_samples_coverage_alone(self) -> None:
        failed = ([_cat("destructive_endpoint_without_declared_auth", "spec", collected=False)], 0)
        shared = combine({**self.SAMPLE, "spec": failed})

        self.assertTrue(shared["coverage_complete"])
        self.assertEqual(shared["verdict"], "Needs Review")
        self.assertFalse(shared["posture"]["coverage_complete"])
        self.assertEqual(shared["posture"]["verdict"], "Insufficient Coverage")

    def test_virustotal_dissent_is_about_the_file_not_the_api(self) -> None:
        clean = {"static": ([_cat("stripped_metadata", "static")], 0)}
        shared = combine({**clean, "spec": ([_cat("plaintext_transport", "spec")], 0)},
                         third_party_dissent=True, dissent_detail="12 engines")

        self.assertTrue(shared["dissent_floor_applied"])
        self.assertFalse(shared["posture"]["dissent_floor_applied"])

    def test_cases_with_one_question_are_unchanged(self) -> None:
        for contributions in ({"spec": self.SPEC},
                              {"spec": self.SPEC, "api": ([_cat("missing_security_headers", "api")], 0)},
                              self.SAMPLE):
            with self.subTest(modules=sorted(contributions)):
                result = combine(contributions)
                self.assertNotIn("posture", result)
                self.assertNotIn("banded_apart", result)

    def test_the_api_tester_is_banded_apart_too(self) -> None:
        api = ([_cat("missing_security_headers", "api", present=True)], 0)
        shared = combine({**self.SAMPLE, "api": api})

        self.assertEqual(shared["verdict"], "Needs Review")
        self.assertEqual(shared["banded_apart"], ["api"])


class AnExtensionBesideASample(unittest.TestCase):
    """Agreed 1 Dec: an extension in a sample's case gets its own verdict.

    Pooled, an unrelated store extension raised benign samples at
    Corroborated or stronger from 14.4% to 27.4% (799 real cases x 394).
    """

    SAMPLE = {"static": ([_cat("stripped_metadata", "static", present=True)], 1),
              "dynamic": ([_cat("process_injection", "dynamic")], 2)}
    EXTENSION = ([_cat("dynamic_code_execution", "extension", present=True),
                  _cat("broad_host_access", "extension")], 4)

    def test_it_does_not_move_the_samples_verdict(self) -> None:
        alone = combine(self.SAMPLE)
        shared = combine({**self.SAMPLE, "extension": self.EXTENSION})
        for key in ("band", "verdict", "counts", "evidence", "coverage_complete"):
            self.assertEqual(shared[key], alone[key], key)

    def test_it_gets_its_own_verdict_beside_it(self) -> None:
        shared = combine({**self.SAMPLE, "extension": self.EXTENSION})
        apart = combine({"extension": self.EXTENSION})
        self.assertEqual(shared["extension"]["verdict"], apart["verdict"])
        self.assertEqual(shared["banded_apart"], ["extension"])
        self.assertIn("extension", shared["modules_run"])
        self.assertEqual(shared["subscores"]["extension"], 4)

    def test_on_its_own_it_is_the_headline(self) -> None:
        result = combine({"extension": self.EXTENSION})
        self.assertNotIn("banded_apart", result)
        self.assertEqual(result["verdict"], "Needs Review")

    def test_a_spec_beside_an_extension_is_posture_and_the_extension_heads(self) -> None:
        spec = ([_cat("plaintext_transport", "spec", present=True)], 0)
        result = combine({"extension": self.EXTENSION, "spec": spec})
        self.assertEqual(result["banded_apart"], ["spec"])
        self.assertEqual(result["verdict"], "Needs Review")
        self.assertIn("posture", result)

    def test_all_three_subjects_in_one_case(self) -> None:
        spec = ([_cat("plaintext_transport", "spec", present=True)], 0)
        result = combine({**self.SAMPLE, "extension": self.EXTENSION, "spec": spec})
        self.assertEqual(result["banded_apart"], ["extension", "spec"])
        self.assertEqual(result["verdict"], combine(self.SAMPLE)["verdict"])


class SerialisedCategoriesRebuild(unittest.TestCase):
    """A detonation happens in another process; its categories arrive as JSON."""

    def test_a_round_trip_preserves_the_claim(self) -> None:
        rebuilt = categories_from_json([{
            "name": "packed_payload", "module": "dynamic", "collected": True,
            "present": True, "strong": True, "detail": "5 rules",
            "reason": "YARA matched memory but not disk",
        }])

        self.assertEqual(len(rebuilt), 1)
        self.assertTrue(rebuilt[0].strong)

    def test_the_invariants_still_apply_on_the_way_back_in(self) -> None:
        # A summary claiming a category is present with no reason would produce
        # a verdict nobody can explain. It is dropped, not trusted.
        rebuilt = categories_from_json([{
            "name": "packed_payload", "module": "dynamic",
            "present": True, "reason": "",
        }])

        self.assertEqual(rebuilt, [])

    def test_one_unreadable_row_does_not_make_a_case_unreadable(self) -> None:
        # A summary written months ago should not fail to load because of one
        # bad entry. What is dropped shows up as missing coverage instead.
        rebuilt = categories_from_json([
            {"name": "packed_payload", "module": "dynamic"},
            "not a dict",
            {"name": "NOT AN IDENTIFIER", "module": "dynamic"},
            {"name": "external_contact", "module": "dynamic"},
        ])

        self.assertEqual([c.name for c in rebuilt],
                         ["packed_payload", "external_contact"])

    def test_nothing_at_all_rebuilds_to_nothing(self) -> None:
        self.assertEqual(categories_from_json(None), [])


class TheDissentFloor(unittest.TestCase):
    def test_it_floors_a_clean_verdict(self) -> None:
        result = combine(
            {"static": ([_cat("stripped_metadata", "static")], 0),
             "dynamic": ([_cat("process_injection", "dynamic")], 0)},
            third_party_dissent=True,
            dissent_detail="60 of 70 engines disagree")

        self.assertEqual(result["verdict"], "Needs Review")
        self.assertTrue(result["dissent_floor_applied"])
        self.assertIn("60 of 70", result["dissent_floor_reason"])

    def test_it_cannot_reach_the_high_bands(self) -> None:
        result = combine({"static": ([_cat("stripped_metadata", "static")], 0)},
                         third_party_dissent=True)

        self.assertEqual(result["severity"], "Medium")

    def test_it_leaves_a_higher_band_alone(self) -> None:
        result = combine(
            {"static": ([_cat("known_malware_signature", "static", present=True)], 0),
             "dynamic": ([_cat("process_injection", "dynamic", present=True)], 0)},
            third_party_dissent=True)

        self.assertEqual(result["verdict"], "Elevated Attention")
        self.assertFalse(result["dissent_floor_applied"])

    def test_the_reason_is_empty_when_the_floor_did_not_fire(self) -> None:
        result = combine({"static": ([_cat("stripped_metadata", "static")], 0)},
                         third_party_dissent=False, dissent_detail="unused")

        self.assertEqual(result["dissent_floor_reason"], "")


class TheOutputIsSelfDescribing(unittest.TestCase):
    def test_it_names_the_model(self) -> None:
        result = combine({"static": ([_cat("stripped_metadata", "static")], 0)})

        self.assertEqual(result["score_model"], "corroboration-v1")

    def test_nothing_at_all_is_insufficient_coverage(self) -> None:
        """**This test's name was right and its assertion was not.** It pinned
        `Low` / `No Evidence` -- the cleanest band the model can produce -- for
        a case where no module contributed anything at all.

        The `NOTHING_COLLECTED` guard required `categories` to be non-empty, so
        it covered a run whose collectors all failed and missed the run that
        never happened. Found by pointing `ringforge combine` at an empty
        directory and being told "No Indicators Found".
        """
        result = combine({})

        self.assertEqual(result["severity"], "Unknown")
        self.assertEqual(result["band"], "Nothing Collected")
        self.assertEqual(result["verdict"], "Insufficient Coverage")
        self.assertEqual(result["modules_run"], [])

    def test_a_run_that_collected_nothing_is_still_covered(self) -> None:
        """The case the guard already handled, kept so the widened condition
        does not quietly replace it."""
        uncollected = _cat("stripped_metadata", "static",
                           collected=False, present=False)
        result = combine({"static": ([uncollected], 0)})

        self.assertEqual(result["severity"], "Unknown")
        self.assertEqual(result["band"], "Nothing Collected")

    def test_a_module_that_ran_and_found_nothing_still_reads_clean(self) -> None:
        """The distinction the whole model exists to draw: this one *is*
        `No Evidence`, and widening the guard must not swallow it."""
        clean = _cat("stripped_metadata", "static", present=False)
        result = combine({"static": ([clean], 0)})

        self.assertEqual(result["band"], "No Evidence")
        self.assertNotEqual(result["severity"], "Unknown")


if __name__ == "__main__":
    unittest.main()
