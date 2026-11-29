import os
import pandas as pd
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, accuracy_score

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "dataset", "spam.csv")
MODEL_DIR = os.path.join(BASE, "models")

def train():
    df = pd.read_csv(DATA)
    df = df[["label", "text"]].dropna()
    df["label"] = df["label"].str.lower().str.strip()
    df = df[df["label"].isin(["spam", "ham"])]
    if len(df) < 10 or df["label"].nunique() < 2:
        raise ValueError("Dataset must contain at least 10 rows and both spam and ham labels.")
    X_train, X_test, y_train, y_test = train_test_split(
        df["text"].astype(str), df["label"], test_size=0.2, random_state=42, stratify=df["label"])
    vectorizer = TfidfVectorizer(lowercase=True, stop_words="english", ngram_range=(1, 2),
                                 max_features=10000, sublinear_tf=True)
    Xtr = vectorizer.fit_transform(X_train)
    Xte = vectorizer.transform(X_test)
    model = MultinomialNB(alpha=0.35)
    model.fit(Xtr, y_train)
    pred = model.predict(Xte)
    print("Validation accuracy:", round(accuracy_score(y_test, pred), 4))
    print(classification_report(y_test, pred, zero_division=0))
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(model, os.path.join(MODEL_DIR, "spam_model.joblib"))
    joblib.dump(vectorizer, os.path.join(MODEL_DIR, "vectorizer.joblib"))
    print("Saved model and vectorizer in models/")

if __name__ == "__main__":
    train()
