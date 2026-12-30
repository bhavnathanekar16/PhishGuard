import os
import sys
import joblib
import pandas as pd

from urllib.parse import urlparse

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.pipeline import Pipeline
from sklearn.linear_model import LogisticRegression

from sklearn.model_selection import GroupShuffleSplit

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report
)


# ============================================================
# PATHS
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

DATA_PATH = os.path.join(
    BASE_DIR,
    "data",
    "phishguard_training_data.csv"
)


# ============================================================
# IMPORT FEATURE EXTRACTION
# ============================================================

SRC_DIR = os.path.join(
    BASE_DIR,
    "src"
)

if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from feature_extraction import extract_url_features


# ============================================================
# HEADER
# ============================================================

print("=" * 70)
print("PHISHGUARD DOMAIN-AWARE MODEL EVALUATION")
print("=" * 70)


# ============================================================
# LOAD FEATURE DATA
# ============================================================

print("\nLoading feature dataset...")

feature_data = pd.read_csv(
    DATA_PATH
)

print(
    f"Dataset shape: {feature_data.shape}"
)


if "label" not in feature_data.columns:
    raise ValueError(
        "The feature dataset must contain a 'label' column."
    )


# ============================================================
# LOAD ORIGINAL URL DATASET
# ============================================================

print("\nLoading original URL dataset...")

try:
    from ucimlrepo import fetch_ucirepo
except ImportError:
    raise ImportError(
        "ucimlrepo is not installed.\n"
        "Run: pip install ucimlrepo"
    )


print("Fetching PhiUSIIL dataset...")

phishing_dataset = fetch_ucirepo(
    id=967
)

original_data = (
    phishing_dataset.data.original.copy()
)

print(
    f"Original dataset shape: "
    f"{original_data.shape}"
)


# ============================================================
# CHECK ORIGINAL DATA
# ============================================================

if "URL" not in original_data.columns:
    raise ValueError(
        "The original dataset does not contain a URL column."
    )

if "label" not in original_data.columns:
    raise ValueError(
        "The original dataset does not contain a label column."
    )


# ============================================================
# PREPARE ORIGINAL DATA
# ============================================================

original_data = original_data[
    ["URL", "label"]
].copy()

original_data = original_data.dropna(
    subset=["URL", "label"]
)

original_data["URL"] = (
    original_data["URL"]
    .astype(str)
    .str.strip()
)


# ============================================================
# REMOVE DUPLICATE URLS
# ============================================================

original_data = (
    original_data
    .drop_duplicates(subset=["URL"])
    .reset_index(drop=True)
)


print(
    f"Unique URLs available: "
    f"{len(original_data)}"
)


# ============================================================
# EXTRACT DOMAIN
# ============================================================

def extract_domain(url):

    try:

        if not isinstance(url, str):
            return ""

        clean_url = url.strip()

        if not clean_url:
            return ""

        if not clean_url.startswith(
            ("http://", "https://")
        ):
            clean_url = "http://" + clean_url

        parsed = urlparse(
            clean_url
        )

        hostname = parsed.hostname

        if hostname:
            return hostname.lower()

        return ""

    except Exception:

        return ""


print("\nExtracting domain groups...")

original_data["domain"] = (
    original_data["URL"]
    .apply(extract_domain)
)


original_data = original_data[
    original_data["domain"] != ""
].copy()


print(
    f"Unique domains: "
    f"{original_data['domain'].nunique()}"
)


# ============================================================
# RECREATE FEATURES FROM URLS
# ============================================================

print(
    "\nRecreating features from original URLs..."
)

feature_rows = []

total_urls = len(original_data)

for index, row in original_data.iterrows():

    features = extract_url_features(
        row["URL"]
    )

    features["label"] = row["label"]

    feature_rows.append(
        features
    )

    current_number = index + 1

    if current_number % 50000 == 0:

        print(
            f"Processed "
            f"{current_number}/{total_urls} URLs..."
        )


recreated_data = pd.DataFrame(
    feature_rows
)


print(
    f"\nRecreated feature dataset shape: "
    f"{recreated_data.shape}"
)


# ============================================================
# ADD DOMAIN
# ============================================================

recreated_data["domain"] = (
    original_data["domain"].values
)


# ============================================================
# REMOVE EXPLANATION-ONLY COLUMN
# ============================================================

if "MatchedSuspiciousWords" in recreated_data.columns:

    recreated_data = recreated_data.drop(
        columns=["MatchedSuspiciousWords"]
    )


# ============================================================
# PREPARE X AND Y
# ============================================================

X = recreated_data.drop(
    columns=[
        "label",
        "domain"
    ]
)

y = recreated_data["label"]

groups = recreated_data["domain"]


print(
    f"\nFeatures: {X.shape[1]}"
)

print(
    f"Samples: {len(X)}"
)

print(
    f"Unique domains: {groups.nunique()}"
)


# ============================================================
# DOMAIN-AWARE SPLIT
# ============================================================

print(
    "\nCreating domain-aware train/test split..."
)


splitter = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)


train_indices, test_indices = next(
    splitter.split(
        X,
        y,
        groups=groups
    )
)


X_train = X.iloc[
    train_indices
]

X_test = X.iloc[
    test_indices
]

y_train = y.iloc[
    train_indices
]

y_test = y.iloc[
    test_indices
]

train_domains = groups.iloc[
    train_indices
]

test_domains = groups.iloc[
    test_indices
]


print(
    f"Training samples: "
    f"{len(X_train)}"
)

print(
    f"Testing samples : "
    f"{len(X_test)}"
)

print(
    f"Training domains: "
    f"{train_domains.nunique()}"
)

print(
    f"Testing domains : "
    f"{test_domains.nunique()}"
)


# ============================================================
# CHECK DOMAIN LEAKAGE
# ============================================================

overlapping_domains = (
    set(train_domains)
    .intersection(
        set(test_domains)
    )
)


print(
    f"\nOverlapping domains: "
    f"{len(overlapping_domains)}"
)


if overlapping_domains:

    raise ValueError(
        "Domain leakage detected!"
    )


print(
    "Domain leakage check: PASSED"
)


# ============================================================
# MODEL PREPROCESSING
# ============================================================

print(
    "\nPreparing fresh evaluation model..."
)


categorical_features = [
    "TLD"
]


numerical_features = [
    column
    for column in X.columns
    if column not in categorical_features
]


preprocessor = ColumnTransformer(
    transformers=[
        (
            "num",
            StandardScaler(),
            numerical_features
        ),
        (
            "cat",
            OneHotEncoder(
                handle_unknown="ignore"
            ),
            categorical_features
        )
    ]
)


# ============================================================
# MODEL
# ============================================================

model = Pipeline(
    steps=[
        (
            "preprocessor",
            preprocessor
        ),
        (
            "classifier",
            LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                random_state=42
            )
        )
    ]
)


# ============================================================
# TRAIN
# ============================================================

print(
    "\nTraining fresh model on "
    "domain-aware training data..."
)


model.fit(
    X_train,
    y_train
)


print(
    "Training completed."
)


# ============================================================
# PREDICTIONS
# ============================================================

print(
    "\nGenerating predictions..."
)


y_pred = model.predict(
    X_test
)


y_probability = model.predict_proba(
    X_test
)[:, 1]


# ============================================================
# METRICS
# ============================================================

accuracy = accuracy_score(
    y_test,
    y_pred
)

precision = precision_score(
    y_test,
    y_pred,
    zero_division=0
)

recall = recall_score(
    y_test,
    y_pred,
    zero_division=0
)

f1 = f1_score(
    y_test,
    y_pred,
    zero_division=0
)

roc_auc = roc_auc_score(
    y_test,
    y_probability
)


cm = confusion_matrix(
    y_test,
    y_pred
)


# ============================================================
# RESULTS
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "DOMAIN-AWARE EVALUATION RESULTS"
)

print(
    "=" * 70
)


print(
    f"\nAccuracy : {accuracy:.4f}"
)

print(
    f"Precision: {precision:.4f}"
)

print(
    f"Recall   : {recall:.4f}"
)

print(
    f"F1 Score : {f1:.4f}"
)

print(
    f"ROC-AUC  : {roc_auc:.4f}"
)


print(
    "\nConfusion Matrix:"
)

print(
    cm
)


print(
    "\nClassification Report:"
)

print(
    classification_report(
        y_test,
        y_pred,
        target_names=[
            "Phishing",
            "Legitimate"
        ],
        zero_division=0
    )
)


# ============================================================
# FINAL
# ============================================================

print(
    "\n" + "=" * 70
)

print(
    "Domain-aware evaluation completed."
)

print(
    "The saved production model was NOT modified."
)

print(
    "=" * 70
)