# Thesis Summary

**Title:** Developing a Python-Based Deep Learning Model for Phishing Detection  
**Author:** Cooper Timmins  
**Supervisor:** Janusz Korniak, PhD

The thesis experiment used a prepared phishing detection dataset with 235,795 records, 56 columns, and 50 numerical features. The dataset contained 134,850 phishing websites and 100,945 legitimate websites.

Reported thesis results:

| Model | Accuracy | False positives | Missed phishing websites |
| --- | ---: | ---: | ---: |
| Logistic Regression | 99.987% | 6 | 0 |
| Deep Learning | 99.996% | 2 | 0 |

The deployed web app uses a separate URL-only pipeline so it can analyze pasted URL text safely without visiting submitted websites.

