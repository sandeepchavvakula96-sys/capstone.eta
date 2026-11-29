
import os
import pandas as pd
import joblib

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# ==========================================
# MAILGUARD AI - PROJECT PATHS
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_PATH = os.path.join(BASE_DIR, "dataset", "spam.csv")
MODEL_DIR = os.path.join(BASE_DIR, "models")

MODEL_PATH = os.path.join(MODEL_DIR, "spam_model.joblib")
VECTORIZER_PATH = os.path.join(MODEL_DIR, "vectorizer.joblib")


# ==========================================
# LOAD DATASET
# ==========================================

def load_dataset():

    if not os.path.exists(DATA_PATH):
        raise FileNotFoundError(
            f"Dataset not found: {DATA_PATH}"
        )

    try:
        df = pd.read_csv(DATA_PATH, encoding="utf-8")
    except UnicodeDecodeError:
        df = pd.read_csv(DATA_PATH, encoding="latin-1")

    required_columns = {"label", "text"}

    if not required_columns.issubset(df.columns):
        raise ValueError(
            "spam.csv must contain these columns: label, text"
        )

    df = df[["label", "text"]].copy()

    df.dropna(inplace=True)

    df["label"] = (
        df["label"]
        .astype(str)
        .str.lower()
        .str.strip()
    )

    df["text"] = (
        df["text"]
        .astype(str)
        .str.strip()
    )

    df = df[df["label"].isin(["spam", "ham"])]

    df = df[df["text"] != ""]

    df.drop_duplicates(inplace=True)

    if len(df) < 10:
        raise ValueError(
            "Dataset must contain at least 10 valid records."
        )

    class_counts = df["label"].value_counts()

    if "spam" not in class_counts or "ham" not in class_counts:
        raise ValueError(
            "Dataset must contain both spam and ham records."
        )

    if class_counts["spam"] < 2 or class_counts["ham"] < 2:
        raise ValueError(
            "At least 2 records are required for each category."
        )

    return df


# ==========================================
# TRAIN MACHINE LEARNING MODEL
# ==========================================

def train():

    print("\n======================================")
    print("       MAILGUARD AI TRAINING")
    print("======================================")

    # Load dataset
    df = load_dataset()

    print("\nDataset loaded successfully!")

    print("Total records:", len(df))
    print("Spam records:", (df["label"] == "spam").sum())
    print("Ham records:", (df["label"] == "ham").sum())

    # Separate input and output
    X = df["text"]
    y = df["label"]

    # Split dataset
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("\nTraining records:", len(X_train))
    print("Testing records:", len(X_test))

    # Convert text into numerical features
    vectorizer = TfidfVectorizer(
        lowercase=True,
        stop_words="english",
        ngram_range=(1, 2),
        max_features=10000,
        sublinear_tf=True
    )

    try:
        X_train_vectorized = vectorizer.fit_transform(X_train)
        X_test_vectorized = vectorizer.transform(X_test)

    except ValueError as error:
        raise ValueError(
            f"Unable to process dataset text: {error}"
        )

    # Train model
    model = MultinomialNB(alpha=0.35)

    model.fit(
        X_train_vectorized,
        y_train
    )

    print("\nModel training completed!")

    # ======================================
    # MODEL EVALUATION
    # ======================================

    predictions = model.predict(X_test_vectorized)

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    print("\n======================================")
    print("           MODEL RESULTS")
    print("======================================")

    print(
        "\nModel Accuracy:",
        round(accuracy * 100, 2),
        "%"
    )

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            labels=["ham", "spam"],
            zero_division=0
        )
    )

    print("\nConfusion Matrix:")

    print(
        confusion_matrix(
            y_test,
            predictions,
            labels=["ham", "spam"]
        )
    )

    # ======================================
    # SAVE MODEL AND VECTORIZER
    # ======================================

    os.makedirs(MODEL_DIR, exist_ok=True)

    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)

    print("\n======================================")
    print("       MODEL SAVED SUCCESSFULLY")
    print("======================================")

    print("\nModel file:")
    print(MODEL_PATH)

    print("\nVectorizer file:")
    print(VECTORIZER_PATH)

    print("\nTraining completed successfully!")


# ==========================================
# RUN TRAINING
# ==========================================

if __name__ == "__main__":
    train()
