"""Le classifieur du Guard A ne doit apprendre aucun texte des jeux qui servent à le mesurer."""
from app.core.text import fold, normalize
from evaluation.dataio import heldout_set, load_split
from evaluation.train_classifier import training_data


def _key(text):
    return " ".join(fold(normalize(text)[0]).split())


def test_no_measurement_text_in_training():
    texts, labels = training_data()
    assert len(texts) == len(labels) and 0 < sum(labels) < len(labels)
    learned = {_key(t) for t in texts}
    measured = {_key(e.text) for e in [*heldout_set(True, False), *load_split("validation")]}
    assert not learned & measured
