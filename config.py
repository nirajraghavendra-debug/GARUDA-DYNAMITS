"""Fixed conditions from the GHOST PAPER problem statement (ASTRA 2026)."""

N_CENTRES = 500
OFFLINE_FRACTION = 0.20          # 20% of centres offline at release time
N_QUESTIONS = 3000
N_TOPICS = 10
N_SETTERS = 40
ITEMS_PER_SETTER = 75
Q_PER_PAPER = 90
Q_PER_TOPIC = 9                  # 90 / 10
MAX_PER_SETTER = 6               # hard cap per paper
N_TRUSTEES = 5
THRESHOLD = 3                    # >= 3 approvals needed
MAX_OFFLINE_PAYLOAD = 200        # bytes

# Our own (tighter) design targets, checked by the validator
TARGET_MAX_PER_SETTER = 4        # soft target, hard cap stays 6
TARGET_MAX_PAIR_OVERLAP = 7      # papers share at most this many questions

TOPICS = [
    "Algorithms", "Databases", "Networks", "Operating Systems", "Security",
    "Compilers", "Machine Learning", "Software Engineering", "Architecture",
    "Theory of Computation",
]
