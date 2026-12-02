
import pandas as pd
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)


# 1. Define project paths
PROJECT_DIR = Path(__file__).resolve().parents[1]

DATA_PATH = PROJECT_DIR / "data" / "raw" / "SMSSpamCollection"
MODEL_PATH = PROJECT_DIR / "models" / "scam_model.pkl"


# 2. Load dataset
print("Loading SMS dataset...")

if not DATA_PATH.exists():
    raise FileNotFoundError(
        f"Dataset not found: {DATA_PATH}"
    )

df = pd.read_csv(
    DATA_PATH,
    sep="\t",
    header=None,
    names=["label", "message"],
    encoding="utf-8"
)

print("\nDataset loaded successfully!")
print("Total messages:", len(df))


# 3. Audit and clean dataset

df = df.dropna(subset=["label", "message"])

df["label"] = df["label"].astype(str).str.strip().str.lower()
df["message"] = df["message"].astype(str).str.strip()

print("\nAll labels found in dataset:")
print(df["label"].value_counts(dropna=False))

# Identify unexpected labels
unexpected = df[~df["label"].isin(["ham", "spam"])]

print("\nUnexpected label count:", len(unexpected))

if not unexpected.empty:
    print("\nUnexpected labels:")
    print(unexpected["label"].value_counts())

# Keep only supported labels
df = df[df["label"].isin(["ham", "spam"])]

df = df.drop_duplicates(subset=["label", "message"])

print("\nFinal dataset distribution:")
print(df["label"].value_counts())

print("Final usable messages:", len(df))

# 4. Prepare features and labels
X = df["message"]
y = df["label"]


# 5. Split training and testing data
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining messages:", len(X_train))
print("Testing messages:", len(X_test))


# 6. Create ML pipeline
model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            stop_words="english",
            ngram_range=(1, 2),
            max_features=10000
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            class_weight="balanced"
        )
    )
])


# 7. Train model
print("\nTraining ScamShield model...")

model.fit(X_train, y_train)

print("Training completed!")


# 8. Evaluate model
predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\n========== MODEL RESULTS ==========")
print(f"Accuracy: {accuracy:.4f}")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        predictions,
        labels=["ham", "spam"],
        zero_division=0
    )
)

print("Confusion Matrix:")
print(
    confusion_matrix(
        y_test,
        predictions,
        labels=["ham", "spam"]
    )
)


# 9. Save trained model
MODEL_PATH.parent.mkdir(
    parents=True,
    exist_ok=True
)

joblib.dump(model, MODEL_PATH)

print("\nModel saved successfully!")
print("Model location:", MODEL_PATH)
