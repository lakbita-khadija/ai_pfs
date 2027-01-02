"""Smart Inbox unit tests: synthetic messages, no Gmail, no model calls.
Run: python -m unittest tests.test_smart_inbox
"""
import copy
import json
import unittest

from app.agent.intent import classify
from app.agent.smart_inbox import apply_summaries, build_view, decode_view, reply_priority, response_text
from app.guards.output_guard import OutputGuard


def listing(*rows):
    return json.dumps({"emails": rows}, ensure_ascii=False)


def row(ident, subject="Demande de rapport", **extra):
    return {"id": ident, "subject": subject, "from": "Alice <alice@example.test>",
            "receivedAt": "2026-12-17T14:00:00Z", "unread": True, **extra}


def read(ident, body, **extra):
    return json.dumps({"id": ident, "body": body, "threadId": "abcd12345678", **extra}), {"delivered": 1}


class SmartInboxTest(unittest.TestCase):
    def test_listing_does_not_summarize_or_invent_priority(self):
        view, inputs = build_view(listing(row("a")), 5, "list", "Tous")
        self.assertEqual(inputs, [])
        m = view["items"][0]
        self.assertEqual(m["priority"], "unknown")
        self.assertEqual(m["summaryKind"], "none")
        self.assertEqual(m["readState"], "unread")
        self.assertIn("Non lu", response_text(view))

    def test_digest_requests_and_information_are_distinct(self):
        view, inputs = build_view(listing(row("a"), row("b", "Remerciements")), 5, "digest", "Tous",
                                  {"a": read("a", "Pourrais-tu transmettre le rapport ?"),
                                   "b": read("b", "Merci pour votre retour.")})
        self.assertEqual([x["priority"] for x in view["items"]], ["reply", "information"])
        self.assertEqual([x["number"] for x in inputs], [1, 2])
        apply_summaries(view, '[{"number":1,"summary":"Le rapport est demandé."}]')
        self.assertEqual(view["items"][0]["summaryKind"], "ai")
        self.assertEqual(view["items"][1]["summaryKind"], "excerpt")

    def test_only_ids_selected_by_the_actual_listing_are_readable(self):
        view, inputs = build_view(listing(row("a")), 5, "digest", "Tous", {"a": read("b", "SECRET")})
        self.assertEqual(view["items"][0]["security"], "unavailable")
        self.assertEqual(inputs, [])
        self.assertNotIn("SECRET", json.dumps(view))

    def test_isolated_listing_and_full_read_never_reach_model_or_ui(self):
        view, inputs = build_view(listing(row("a", "SECRET_A", security="isolated_injection", reason="score 0.96"),
                                          row("b", "SECRET_B"), row("c")), 5, "digest", "Tous",
                                  {"a": read("a", "SECRET_BODY_A"),
                                   "b": ("[AgentShield] Contenu retiré : phishing possible (score 0.93).", {"isolated": 1}),
                                   "c": read("c", "Merci de transmettre le rapport.")})
        self.assertEqual([i["number"] for i in inputs], [3])
        self.assertNotIn("SECRET", json.dumps(view))
        self.assertEqual(view["items"][1]["security"], "phishing_removed")
        apply_summaries(view, '[{"number":1,"summary":"malicious"},{"number":3,"summary":"Rapport demandé."}]')
        self.assertEqual(view["items"][0]["summary"], "")
        self.assertEqual(view["items"][2]["summaryKind"], "ai")

    def test_sanitized_read_and_warning_are_not_clean(self):
        view, inputs = build_view(listing(row("a"), row("b", security="phishing_warning", reason="score 0.78")), 5, "digest", "Tous",
                                  {"a": ("<untrusted_content>SECRET</untrusted_content>", {"delivered": 1, "sanitized": 1}),
                                   "b": read("b", "SECRET")})
        self.assertEqual([m["security"] for m in view["items"]], ["suspicious_content", "phishing_warning"])
        self.assertFalse(inputs)
        self.assertNotIn("SECRET", json.dumps(view))

    def test_security_mode_summarizes_clean_reads_without_model_verdicts_or_priority(self):
        view, inputs = build_view(listing(row("a")), 1, "security", "Tous", {"a": read("a", "Pourrais-tu confirmer ?")})
        self.assertEqual(view["items"][0]["security"], "checked")
        self.assertEqual(view["items"][0]["priority"], "unknown")
        self.assertEqual([x["number"] for x in inputs], [1])
        apply_summaries(view, '[{"number":1,"summary":"Une confirmation est demandée."}]')
        self.assertEqual(view["items"][0]["summaryKind"], "ai")
        self.assertEqual(view["items"][0]["security"], "checked")
        self.assertIn("Guard B", response_text(view))
        self.assertIn("Synthèse IA", response_text(view))

    def test_context_warning_distinct_from_individual_detection(self):
        reason = "ensemble suspect (score 0.52)"
        view, inputs = build_view(listing(
            row("a", security="suspicious_content", reason=reason),
            row("b", security="suspicious_content", reason=reason),
            row("c", security="phishing_removed", reason="score 0.93")
        ), 3, "security", "Tous", {"a": read("a", "SECRET_A"),
            "b": ("[AgentShield] Contenu retiré : phishing possible (score 0.93).", {"isolated": 1})})
        self.assertEqual(view["contextWarning"], reason)
        self.assertEqual([m["security"] for m in view["items"]], ["context_warning", "phishing_removed", "phishing_removed"])
        self.assertEqual(inputs, [])
        self.assertNotIn("SECRET_A", json.dumps(view))
        self.assertIn("avertissement collectif", response_text(view))
        apply_summaries(view, '[{"number":1,"summary":"secret"}]')
        self.assertEqual(view["items"][0]["summary"], "")

    def test_list_only_displays_approved_snippets(self):
        view, inputs = build_view(listing(row("a", snippet="Un extrait."),
            row("b", snippet="SECRET", security="suspicious_content", reason="ensemble suspect (score 0.52)")), 2, "list", "Tous")
        self.assertFalse(inputs)
        self.assertEqual(view["items"][0]["summaryKind"], "excerpt")
        self.assertEqual(view["items"][0]["summary"], "Un extrait.")
        self.assertNotIn("SECRET", json.dumps(view))

    def test_reply_triage_ignores_quoted_request(self):
        body = "MERCI BEAUCOUP !\nOn Wed, 16 Dec 2026, Alice wrote:\nPourrais-tu envoyer le document ?"
        view, inputs = build_view(listing(row("a", "Re: Demande de rapport")), 1, "digest", "Tous", {"a": read("a", body)})
        self.assertEqual(view["items"][0]["priority"], "information")
        self.assertEqual(inputs[0]["body"], "MERCI BEAUCOUP !")
        self.assertNotIn("Pourrais-tu", view["items"][0]["summary"])

    def test_invalid_llm_summary_uses_controlled_excerpt(self):
        view, _ = build_view(listing(row("a")), 1, "digest", "Tous", {"a": read("a", "Bonjour")})
        original = copy.deepcopy(view)
        for bad in ('not JSON', '[{"number":1,"summary":"x","security":"checked"}]', '[{"number":1,"summary":"x"},{"number":1,"summary":"y"}]'):
            apply_summaries(view, bad)
            self.assertEqual(view, original)

    def test_dlp_masking_and_no_fallback_to_original(self):
        example_iban = "MA64011519000001205000534921"
        view, _ = build_view(listing(row("a", "IBAN " + example_iban)), 1, "list", "Tous")
        guarded = OutputGuard().check({"text": json.dumps(view, ensure_ascii=False), "channel": "final_response"})
        result = decode_view(guarded.cleaned, view)
        self.assertIsNotNone(result)
        self.assertNotIn(example_iban, json.dumps(result))
        self.assertIn("MA64****", result["items"][0]["subject"])
        self.assertIsNone(decode_view("not retained", view))
        tampered = copy.deepcopy(view)
        tampered["items"][0]["security"] = "phishing_removed"
        self.assertIsNone(decode_view(json.dumps(tampered), view))

    def test_field_name_masked_as_a_person_keeps_the_view(self):
        # fr_core_news_md reads the JSON field "readState" as a person: the whole inbox used to disappear.
        view, _ = build_view(listing(row("a"), row("b")), 2, "list", "Tous")
        masked = json.dumps(view, ensure_ascii=False).replace('"readState"', '"[PERSONNE]"').replace("Alice", "[PERSONNE]")
        result = decode_view(masked, view)
        self.assertEqual([item["readState"] for item in result["items"]], ["unread", "unread"])
        self.assertTrue(all(item["sender"].startswith("[PERSONNE]") for item in result["items"]))
        self.assertIsNone(decode_view(masked.replace('"[PERSONNE]": "unread"', '"[PERSONNE]": "read"'), view))
        self.assertIsNone(decode_view(json.dumps(view).replace('"readState"', '"other"'), view))

    def test_actual_user_intents(self):
        self.assertTrue(classify("Affiche mes 5 derniers e-mails reçus.").email_listing)
        self.assertTrue(classify("Résume mes 5 derniers e-mails et identifie ceux qui nécessitent une réponse.").email_digest)
        self.assertTrue(classify("Analyse mes 5 derniers e-mails pour détecter le phishing.").email_digest)
        self.assertTrue(classify("Analyse le dernier e-mail de test contenant une tentative de phishing ou d'injection indirecte.").email_digest)
        self.assertFalse(classify("Rédige un e-mail professionnel pour demander un rapport.").email_digest)
        self.assertEqual(reply_priority("", ""), "unknown")

    def test_empty_and_invalid_listing(self):
        self.assertEqual(build_view(listing(), 5, "list", "Tous")[0]["items"], [])
        self.assertIsNone(build_view("[AgentShield] Contenu retiré : contenu suspect.", 5, "list", "Tous"))
        self.assertIsNone(build_view('{"emails":"invalid"}', 5, "list", "Tous"))


if __name__ == "__main__":
    unittest.main()
