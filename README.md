# Digital Signature MAC Simulator

A web-based interactive simulator that demonstrates how hashing and Message Authentication Codes (MAC) work using cryptography.

## Prerequisites

Make sure you have [Python](https://www.python.org/downloads/) installed on your system.

## Setup & Running Guide

Follow these steps to get the app running on your local machine:

1. **Clone the repository:**
   ```bash
   git clone https://github.com/mualu-ko/Digital-Signature.git
   cd Digital-Signature
   ```

2. **(Optional but recommended) Create and activate a virtual environment:**
   ```bash
   python -m venv venv
   
   # For Windows:
   venv\Scripts\activate
   
   # For macOS/Linux:
   source venv/bin/activate
   ```

3. **Install the required dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Start the application:**
   ```bash
   python app.py
   ```
   *(Note: If port `5000` is already in use by another application on your PC, you can run it on a different port using: `flask --app app run --port 5001`)*

5. **Open the simulator:**
   Open your web browser and navigate to the local address provided in the terminal, which is usually **[http://127.0.0.1:5000](http://127.0.0.1:5000)**.
