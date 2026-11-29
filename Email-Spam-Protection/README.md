
# 🛡️ MailGuard AI
### AI-Powered Email Spam and Phishing Protection System

MailGuard AI is a machine-learning-based web application designed to identify spam emails and help users recognize potentially suspicious email content.

## 🚀 Features

- User registration and login
- Secure password hashing
- AI-powered spam email detection
- Machine learning using TF-IDF and Naive Bayes
- Email classification: Spam or Safe
- Suspicious URL detection
- Scan history
- User dashboard
- Admin dashboard
- PDF scan report
- SQLite database
- Responsive modern interface

## 🧰 Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web framework |
| HTML | Page structure |
| CSS | Styling and animations |
| JavaScript | Interactive features |
| Scikit-learn | Machine learning |
| Pandas | Dataset processing |
| SQLite | Database |
| Joblib | Model storage |
| ReportLab | PDF reports |

## 📁 Project Structure

```text
Email-Spam-Protection/
├── app.py
├── train_model.py
├── requirements.txt
├── dataset/
│   └── spam.csv
├── models/
├── database/
├── templates/
└── static/
    ├── css/
    └── js/
```

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/sandeepchavvakula96-sys/capstone.eta.git
```

### 2. Open the project folder

```bash
cd capstone.eta/Email-Spam-Protection
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Train the machine learning model

```bash
python train_model.py
```

### 5. Start the application

```bash
python app.py
```

### 6. Open in your browser

```text
http://127.0.0.1:5000
```

## 🧠 Machine Learning Workflow

1. Load the email dataset.
2. Clean and prepare email text.
3. Convert text into numerical features using TF-IDF.
4. Train a Multinomial Naive Bayes classifier.
5. Evaluate the trained model.
6. Save the model and vectorizer.
7. Predict whether new email content is spam or safe.

## 📊 Project Objective

The main objective of MailGuard AI is to demonstrate how machine learning can support email security by classifying suspicious messages and providing a simple interface for email analysis.

## 🔐 Security Note

This project is an educational security tool. Predictions are not guaranteed to be correct. Do not rely on the classifier alone to decide whether an email or link is safe.

## 👨‍💻 Developer

**MailGuard AI – Capstone Project**

GitHub: https://github.com/sandeepchavvakula96-sys/capstone.eta

---
© 2026 MailGuard AI
