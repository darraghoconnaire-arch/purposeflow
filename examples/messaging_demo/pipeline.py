"""Demo pipeline. All data is fake.

Each job declares WHY it uses data. The engine checks that against the labels
in labels.json before letting the job run.
"""

from collections import Counter

from purposeflow import job

SPAM_WORDS = {"free", "prize", "click", "win"}


@job(purpose="safety", inputs=["messages"], output="spam_flags")
def detect_spam(messages):
    """Allowed: messages may be used for safety."""
    rows = []
    for m in messages:
        words = set(m["text"].lower().split())
        rows.append({"message_id": m["message_id"], "is_spam": str(len(words & SPAM_WORDS) >= 2)})
    return rows


@job(purpose="fraud", inputs=["purchases"], output="fraud_flags")
def fraud_score(purchases):
    """Allowed: purchases may be used for fraud detection."""
    rows = []
    for p in purchases:
        suspicious = p["card_country"] != p["billing_country"] or float(p["amount_eur"]) > 500
        rows.append({"purchase_id": p["purchase_id"], "suspicious": str(suspicious)})
    return rows


@job(purpose="ads", inputs=["profile"], output="ads_by_city")
def ads_by_city(profile):
    """Allowed: profile data may be used for ads. Ads are not banned, only ads on message data."""
    counts = Counter(p["city"] for p in profile)
    return [{"city": city, "users": str(n)} for city, n in counts.items()]


@job(purpose="ads", inputs=["profile", "messages"], output="ad_interests")
def build_ad_interests(profile, messages):
    """BLOCKED (direct leak): reads private messages to target ads."""
    interests = {p["user_id"]: [] for p in profile}
    for m in messages:
        if "lisbon" in m["text"].lower():
            interests[m["sender_id"]].append("travel")
    return [{"user_id": u, "interests": ",".join(i)} for u, i in interests.items()]


@job(purpose="safety", inputs=["messages"], output="message_stats")
def message_stats(messages):
    """Allowed: safety team counts messages per sender. Output inherits {safety}."""
    counts = Counter(m["sender_id"] for m in messages)
    return [{"user_id": u, "messages_sent": str(n)} for u, n in counts.items()]


@job(purpose="ads", inputs=["message_stats"], output="ads_from_activity")
def ads_from_stats(message_stats):
    """BLOCKED (laundering): message data passed through message_stats first,
    but the label travelled with it, so ads still can't use it."""
    return [{"user_id": r["user_id"], "segment": "chatty"} for r in message_stats if int(r["messages_sent"]) >= 2]


PIPELINE = [detect_spam, fraud_score, ads_by_city, build_ad_interests, message_stats, ads_from_stats]
