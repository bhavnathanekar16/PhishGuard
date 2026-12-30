# PhishGuard

## Explainable ML-Based Phishing URL Risk Detector

PhishGuard is a machine-learning based cybersecurity application that analyzes URLs and estimates their phishing risk.

The system combines:

- URL feature engineering
- Machine learning classification
- Security rules
- Risk scoring
- Explainable security indicators
- Scan history
- Dashboard statistics

The goal is not only to classify a URL as legitimate or phishing, but also to explain the characteristics that contribute to its risk.

---

## Features

### 1. URL Risk Detection

Users can enter a URL and receive:

- Risk score from 0 to 100
- Risk level
- Phishing probability
- Legitimate probability
- Security indicators
- Reasons contributing to the risk

Risk levels:

| Risk Score | Risk Level |
|------------|------------|
| 0–29 | LOW RISK |
| 30–59 | MEDIUM RISK |
| 60–79 | HIGH RISK |
| 80–100 | CRITICAL RISK |

### 2. Machine Learning

PhishGuard uses a Logistic Regression model to classify URLs based on URL-based security features.

### 3. Explainable Results

The application shows security indicators and reasons behind the detected risk instead of only displaying a prediction.

### 4. Scan History

Scans are stored locally using SQLite and can be viewed through the frontend.

### 5. Dashboard

The dashboard provides statistics such as:

- Total scans
- Low-risk scans
- Medium-risk scans
- High-risk scans
- Critical-risk scans
- Average risk score

---

## Dataset

PhishGuard uses the PhiUSIIL Phishing URL Dataset from the UCI Machine Learning Repository.

After removing duplicate URLs, the project contains:

- 235,370 unique URLs
- 35 URL features
- 1 target label

The final training dataset contains 235,370 rows and 36 columns.

---

## Machine Learning Pipeline

Raw URL
↓
URL Feature Extraction
↓
Feature Preprocessing
↓
StandardScaler + OneHotEncoder
↓
Logistic Regression
↓
Phishing / Legitimate Probability
↓
Risk Scoring

---

## Feature Engineering

PhishGuard extracts structural and security-related characteristics from URLs.

### URL Structure

- URL length
- Domain length
- Path length
- Number of path segments
- Query length
- Number of slashes
- Number of dots
- Number of hyphens
- Number of underscores
- Number of equals signs
- Number of question marks
- Number of ampersands
- Number of percent symbols
- Number of @ symbols
- Number of colons

### Domain Features

- Domain IP detection
- TLD
- TLD length
- Number of subdomains
- HTTPS detection
- Port detection

### Suspicious Characteristics

- Suspicious keyword detection
- URL shortening service detection
- Obfuscation detection
- Excessive subdomains
- Digit ratio
- Special-character ratio
- Long URL detection
- Query string analysis

---

## Model Evaluation

A random train-test split was initially used during model development.

Because multiple URLs can belong to the same domain, a random split can cause domain leakage.

To obtain a more reliable evaluation, PhishGuard also uses domain-aware validation, where URLs from the same domain are kept within the same split.

### Domain-Aware Evaluation Results

| Metric | Score |
|--------|-------|
| Accuracy | 99.54% |
| Precision | 99.26% |
| Recall | 99.93% |
| F1 Score | 99.60% |
| ROC-AUC | 99.83% |

Evaluation details:

- Training samples: 187,856
- Testing samples: 47,514
- Training domains: 176,061
- Testing domains: 44,016
- Overlapping domains: 0

The zero-overlap result confirms that the test set contains domains not present in the training set.

---

## Risk Scoring

PhishGuard combines machine-learning predictions with rule-based security indicators.

The final risk score uses:

Final Risk Score =
75% Machine Learning Score +
25% Rule-Based Security Score

The machine-learning component uses the predicted phishing probability.

The rule-based component checks characteristics such as:

- IP address instead of domain
- Missing HTTPS
- Suspicious keywords
- Very long URLs
- Excessive subdomains
- URL shorteners
- Obfuscation
- Unusual ports
- High special-character ratio
- Long query strings

This hybrid approach combines learned patterns with transparent security rules.

---

## Explainability

PhishGuard includes feature-importance analysis for the Logistic Regression model.

After preprocessing, the model contains 582 transformed features.

This happens because the categorical TLD feature is converted into multiple one-hot encoded features.

Some of the strongest model features include:

- Number of slashes
- HTTPS usage
- Digit ratio
- Specific TLD categories
- Other URL structural characteristics

Feature importance is calculated using the Logistic Regression coefficients.

Generated files:

models/
├── feature_importance.csv
└── feature_importance.png

---

## Project Architecture

PhishGuard/
│
├── data/
│   ├── phishguard_training_data.csv
│   └── phishguard.db
│
├── models/
│   ├── phishguard_model.joblib
│   ├── confusion_matrix.png
│   ├── feature_importance.png
│   └── feature_importance.csv
│
├── src/
│   ├── feature_extraction.py
│   ├── create_training_data.py
│   ├── train_model.py
│   ├── evaluate_model.py
│   ├── risk_analyzer.py
│   └── feature_importance.py
│
├── backend/
│   ├── app.py
│   └── database.py
│
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   └── App.css
│   └── ...
│
├── requirements.txt
└── README.md

---

## Backend API

PhishGuard provides a Flask REST API.

### Health Check

GET /api/health

Checks whether the backend is running.

### Scan URL

POST /api/scan

Example request:

{
  "url": "https://www.google.com"
}

### Scan History

GET /api/history

Returns previously scanned URLs.

### Dashboard Statistics

GET /api/dashboard-stats

Returns:

- Total scans
- Low-risk scans
- Medium-risk scans
- High-risk scans
- Critical-risk scans
- Average risk score

### Clear History

DELETE /api/history

Deletes stored scan history.

---

## Database

PhishGuard uses SQLite to store scan history.

Each scan stores:

- URL
- Risk score
- Risk level
- Phishing probability
- Legitimate probability
- Reasons
- Scan timestamp

Database location:

data/phishguard.db

---

## Frontend

The frontend is built using:

- React
- Vite
- Axios
- Lucide React

The interface provides:

- URL scanner
- Risk score visualization
- Security indicators
- Detection reasons
- Scan history
- Dashboard statistics
- Responsive design

Frontend:

http://localhost:5173

---

## Installation

### 1. Create Virtual Environment

From the project root:

python -m venv venv

### 2. Activate Virtual Environment

venv\Scripts\activate

### 3. Install Python Dependencies

pip install -r requirements.txt

---

## Run the Backend

From the project root:

python backend\app.py

Backend:

http://127.0.0.1:5000

---

## Run the Frontend

Open another terminal:

cd frontend
npm install
npm run dev

Frontend:

http://localhost:5173

Vite is configured to automatically open the frontend in the browser.

---

## Testing

### Low-Risk Example

https://www.google.com

Expected result:

LOW RISK

### Low-Risk Example

https://example.com

Expected result:

LOW RISK

### Suspicious Example

http://192.168.1.25/login/verify

This URL contains several suspicious characteristics:

- IP address
- No HTTPS
- Login keyword
- Verify keyword

It should receive a very high risk score.

---

## Project Workflow

User enters URL
↓
React Frontend
↓
Flask REST API
↓
URL Feature Extraction
↓
Machine Learning Model
↓
Rule-Based Security Analysis
↓
Combined Risk Score
↓
Security Indicators + Reasons
↓
SQLite Scan History
↓
Result displayed in React UI

---

## Technologies Used

### Programming Languages

- Python
- JavaScript

### Machine Learning

- pandas
- NumPy
- scikit-learn
- Logistic Regression

### Backend

- Flask
- Flask-CORS
- SQLite

### Frontend

- React
- Vite
- Axios
- Lucide React

### Visualization

- Matplotlib
- Seaborn

### Model Persistence

- Joblib

---

## Key Learning Outcomes

This project demonstrates practical experience with:

- Feature engineering
- Binary classification
- Logistic Regression
- Data preprocessing
- Categorical encoding
- Model evaluation
- Domain-aware validation
- Data leakage prevention
- Probability-based risk scoring
- Rule-based security analysis
- Model explainability
- REST API development
- React frontend development
- SQLite database integration
- Full-stack ML application development

---

## Future Improvements

Possible future improvements include:

- DNS-based security features
- SSL certificate analysis
- Domain reputation checks
- Threat-intelligence integration
- Additional machine learning models
- Model monitoring
- Automated model retraining
- Browser extension
- SHAP-based explainability

---

## Disclaimer

PhishGuard is an educational and research project.

The risk score is an automated prediction based on URL characteristics and should not be treated as a definitive security verdict.

Users should avoid entering sensitive information into suspicious websites and rely on trusted security tools for high-risk situations.

---

## Author

Bhavna Thanekar

Computer Engineering Student

PhishGuard combines:

Machine Learning + Cybersecurity + Feature Engineering + Explainable AI + Full-Stack Development