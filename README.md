# BIEL-PD
### Adaptive Bio-Inspired Ensemble Learning Paradigm for Multi-Stage, Self-Evolving and Adversarially Hardened Phishing Detection

BIEL-PD is an intelligent phishing detection research prototype designed to identify suspicious URLs and analyse potential phishing websites using multiple detection signals and machine learning techniques.

The system combines URL-based risk analysis, optional webpage inspection, Artificial Immune System (AIS) detection, threshold optimization, and Random Forest classification to provide interpretable phishing assessments.

It features an interactive React dashboard powered by a FastAPI backend, allowing users to scan URLs, understand detected threats, explore model performance, and examine robustness experiments.

---

## Key Features

- **Intelligent URL Scanning:** Analyses URLs for suspicious patterns, brand impersonation, deceptive domains, and other phishing indicators.
- **Webpage Inspection:** Optionally examines webpage content, redirects, login forms, and suspicious page behaviour.
- **Artificial Immune System (AIS):** Uses cosine-distance-based detection to identify patterns resembling phishing samples.
- **Threshold Optimization:** Selects an AIS detection threshold using validation F1-score optimization (HHO-inspired approach).
- **Random Forest Classification:** Provides a baseline machine learning model for phishing classification.
- **Model Performance Analytics:** Displays accuracy, precision, recall, F1-score, false-positive rate, and false-negative rate.
- **Adversarial Robustness Testing:** Evaluates model behaviour against artificially perturbed phishing examples.
- **Interactive Dashboard:** Provides visual analytics, detection reports, and an intuitive interface.

---

## System Architecture

The project follows a frontend-backend architecture.

1. **Frontend Layer:** React and Vite provide the interactive user interface and visual analytics.
2. **API Layer:** FastAPI handles requests between the frontend and detection engines.
3. **URL Analysis Engine:** Examines URL structure, domain characteristics, and suspicious patterns.
4. **Page Analysis Engine:** Optionally inspects webpage behaviour without executing JavaScript.
5. **Research Model Layer:** Runs Random Forest and AIS-based phishing classification using dataset feature vectors.
6. **Analytics Layer:** Presents evaluation metrics and controlled robustness experiment results.

### Detection Workflow

User Input → URL Analysis → Risk Assessment → Optional Webpage Inspection → Explainable Verdict

The separate research workflow is:

PhiUSIIL Dataset → Preprocessing → Feature Scaling → Model Training → Validation-Based Threshold Selection → Test Evaluation

---

## Machine Learning Models

| Model | Purpose |
|---|---|
| Random Forest | Baseline supervised phishing classification |
| Artificial Immune System (AIS) | Detects phishing-like patterns using cosine distance |
| AIS + Optimized Threshold | Improves AIS classification by selecting a threshold using validation F1-score |

### Artificial Immune System (AIS)

AIS is inspired by the human immune system. It learns representative phishing patterns, called detectors, from phishing training samples.

During prediction, cosine distance measures how closely an input resembles the learned phishing patterns. A smaller distance indicates a closer match.

### Threshold Optimization

The AIS threshold is selected by evaluating 26 candidate values between 0.1 and 0.6 on validation data. The threshold producing the highest validation F1-score is selected.

This is an HHO-inspired threshold-selection approach rather than a full population-based Harris Hawks Optimization implementation.

### Random Forest

Random Forest serves as the baseline supervised learning model. It combines multiple decision trees to classify feature vectors as legitimate or phishing.

---

## Dataset and Preprocessing

The research models use the **UCI PhiUSIIL Phishing URL Dataset (Repository ID: 967)**.

The training pipeline includes:

- Fetching the dataset using `ucimlrepo`.
- Removing label and raw URL-related columns where present.
- Converting feature values into numeric format.
- Handling missing values.
- Splitting the dataset into training, validation, and testing sets using a stratified 60:20:20 split.
- Applying Min-Max Scaling.
- Training and evaluating the classification models.

The trained models and preprocessing artifacts are saved using Joblib.

**Note:** The dataset is downloaded during training and is not bundled with this repository.

---

## Adversarial Robustness Experiment

BIEL-PD includes a controlled experiment to evaluate the AIS model's response to modified phishing feature vectors.

The experiment:
- Applies Gaussian noise to scaled phishing test samples.
- Uses a mean of 0 and standard deviation of 0.2.
- Clips modified feature values to the range [0, 1].
- Evaluates the resulting predictions using accuracy and F1-score.

This is a synthetic feature-perturbation experiment and does not represent a complete simulation of real-world adversarial attacks.

---

## Technology Stack

| Category | Technologies |
|---|---|
| Frontend | React.js, Vite, JavaScript |
| Styling | CSS |
| Visualizations | Chart.js, React Chart.js 2 |
| Backend | Python, FastAPI |
| Machine Learning | Scikit-learn |
| Data Processing | NumPy, Pandas |
| Model Storage | Joblib |
| URL Analysis | Requests, tldextract |
| Testing | Pytest |
| API Communication | Axios |

---

## Project Structure

```text
BIEL-PD/
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── ConfusionDonut.jsx
│   │   │   ├── DetectionChart.jsx
│   │   │   ├── MetricCard.jsx
│   │   │   ├── PipelineFlow.jsx
│   │   │   └── Sidebar.jsx
│   │   │
│   │   ├── pages/
│   │   │   ├── Dashboard.jsx
│   │   │   ├── ScanCenter.jsx
│   │   │   ├── AdversarialLab.jsx
│   │   │   └── ModelAnalytics.jsx
│   │   │
│   │   ├── services/
│   │   │   └── api.js
│   │   │
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── index.css
│   │
│   └── package.json
│
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── detector.py
│   │   ├── models.py
│   │   ├── schemas.py
│   │   ├── url_analysis.py
│   │   ├── page_analysis.py
│   │   └── brands.py
│   │
│   ├── artifacts/
│   │   └── biel_pd.joblib
│   │
│   ├── tests/
│   ├── train.py
│   └── requirements.txt
│
├── data/
│   └── README.md
│
├── README.md
└── .gitignore
```

---

## Installation and Setup

### Prerequisites

- Python 3.10+
- Node.js and npm
- Git

### 1. Clone the Repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd BIEL-PD
```

### 2. Set Up the Backend

```bash
cd backend

python -m venv .venv
```

Activate the virtual environment.

**Windows PowerShell:**

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the backend:

```bash
uvicorn app.main:app --reload
```

Backend URL: `http://127.0.0.1:8000`

API documentation: `http://127.0.0.1:8000/docs`

### 3. Set Up the Frontend

Open another terminal:

```bash
cd frontend

npm install
npm run dev
```

Open the application:

`http://localhost:5173`

### 4. Train the Research Models (Optional)

The repository includes a trained model artifact. To regenerate the models using the UCI dataset:

From the project root:

```bash
python -m pip install -r backend/requirements.txt
python backend/train.py
```

The resulting model artifact will be saved at:

```text
backend/artifacts/biel_pd.joblib
```

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | Checks backend and model availability |
| GET | `/api/metrics` | Retrieves model evaluation metrics |
| GET | `/api/model-info` | Retrieves dataset and model information |
| GET | `/api/sample` | Retrieves a sample dataset feature record |
| POST | `/api/predict` | Performs research-model prediction |
| POST | `/api/scan-url` | Analyses a submitted URL |

---

## Testing

Run the backend test suite from the project root:

```bash
python -m pytest backend/tests -q
```

---

## Important Implementation Notes

- The live URL scanner and dataset-trained research models are separate workflows.
- A pasted URL is evaluated using the URL risk analysis engine and optional webpage inspection.
- The research models require a complete dataset feature vector; they do not directly classify an arbitrary pasted URL.
- Model analytics display held-out dataset evaluation results, not live scanning statistics.
- A low-risk result means that no significant warning signs were identified. It does not guarantee that a website is safe.
- Webpage inspection uses safety restrictions, including private-address blocking, response-size limits, and no JavaScript execution.

---

## Research Significance

BIEL-PD explores the integration of bio-inspired detection concepts and machine learning for phishing identification. By combining interpretable URL analysis with AIS-based detection, threshold selection, and controlled robustness evaluation, the project provides a foundation for studying adaptive and explainable phishing detection systems.

---

## Contributors

- Ankita Kumari
  

---

**BIEL-PD — Towards Intelligent, Explainable and Resilient Phishing Detection.**
