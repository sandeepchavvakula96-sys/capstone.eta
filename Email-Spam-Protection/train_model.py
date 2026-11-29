
import os
import pandas as pd
import joblib

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

# Project paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(BASE_DIR, "dataset", "spam.csv")
MODEL_DIR = os.path.join(BASE_DIR, "models")

MODEL_PATH = os.path.join(MODEL_DIR, "spam_model.joblib")
VECTORIZER_PATH = os.path.join(MODEL_DIR, "vectorizer.joblib")


def train():

    print("\n===================================")
    print("       MAILGUARD AI TRAINING")
    print("===================================\n")

    # Check dataset
    if not os.path.exists(DATA_PATH):
        raise FileNotFoundError(
            f"Dataset not found: {DATA_PATH}"
        )

    # Load dataset
    df = pd.read_csv(DATA_PATH)

    # Check required columns
    required_columns = {"label", "text"}

    if not required_columns.issubset(df.columns):
        raise ValueError(
            "spam.csv must contain 'label' and 'text' columns."
        )

    # Clean dataset
    df = df[["label", "text"]].dropna()

    df["label"] = (
        df["label"]
        .astype(str)
        .str.lower()
        .str.strip()
    )

    df["text"] = df["text"].astype(str).str.strip()

    df = df[
        df["label"].isin(["spam", "ham"])
    ]

    df = df[df["text"] != ""]

    # Validate dataset
    if len(df) < 10:
        raise ValueError(
            "Dataset must contain at least 10 valid records."
        )

    if df["label"].nunique() < 2:
        raise ValueError(
            "Dataset must contain both spam and ham messages."
        )

    print("Total records:", len(df))
    print("Spam records:", (df["label"] == "spam").sum())
    print("Ham records:", (df["label"] == "ham").sum())

    # Split dataset
    X = df["text"]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    # Convert text into numerical features
    vectorizer = TfidfVectorizer(
        lowercase=True,
        stop_words="english",
        ngram_range=(1, 2),
        max_features=10000,
        sublinear_tf=True
    )

    X_train_vectorized = vectorizer.fit_transform(X_train)
    X_test_vectorized = vectorizer.transform(X_test)

    # Train machine learning model
    model = MultinomialNB(alpha=0.35)

    model.fit(
        X_train_vectorized,
        y_train
    )

    # Evaluate model
    predictions = model.predict(X_test_vectorized)

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    print("\n===================================")
    print("          MODEL RESULTS")
    print("===================================")

    print("\nAccuracy:", round(accuracy * 100, 2), "%")

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            zero_division=0
        )
    )

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions))

    # Save model files
    os.makedirs(MODEL_DIR, exist_ok=True)

    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)

    print("\n===================================")
    print("       TRAINING COMPLETED")
    print("===================================")

    print("\nModel saved:", MODEL_PATH)
    print("Vectorizer saved:", VECTORIZER_PATH)


if __name__ == "__main__":
    train()
