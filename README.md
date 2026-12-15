# 🔐 Secure Key Storage in Embedded Systems

A Semester Project focused on secure cryptographic key management, encryption, decryption, and file protection through a web-based interface.

## 📌 Project Overview

Secure Key Storage in Embedded Systems is designed to demonstrate secure handling of cryptographic keys and file encryption operations.

The application provides a web-based interface where users can access the system, manage cryptographic operations, and encrypt or decrypt files.

## ✨ Key Features

- User Login and Authentication
- Secure Key Generation and Management
- File Encryption
- File Decryption
- Upload files directly from the local system
- Support for different cryptographic key types
- Web-based user interface
- Secure handling of cryptographic operations

## 🛠️ Technologies Used

- **Python** – Backend development
- **Flask** – Web application framework
- **HTML5** – Frontend structure
- **CSS3** – Interface styling
- **JavaScript** – Frontend functionality
- **Cryptography Libraries** – Encryption and decryption operations
- **Embedded Hardware:** ESP8266 / NodeMCU (where applicable)

## 💻 System Requirements

Before installing the project, make sure you have:

- Windows, Linux, or macOS
- Python 3.x
- pip (Python package manager)
- Git
- Visual Studio Code (recommended)
- A modern web browser

## 🚀 Installation and Setup

### Step 1: Clone the Repository

Open Command Prompt or Terminal and execute:

```bash
git clone https://github.com/talhacyberdefense-cloud/Secure-Key-Storage-In-Embedded-System.git
```

### Step 2: Navigate to the Project Directory

```bash
cd Secure-Key-Storage-In-Embedded-System
```

### Step 3: Create a Virtual Environment

```bash
python -m venv venv
```

### Step 4: Activate the Virtual Environment

**Windows:**

```bash
venv\Scripts\activate
```

**Linux / macOS:**

```bash
source venv/bin/activate
```

### Step 5: Install Dependencies

If the repository includes a `requirements.txt` file, run:

```bash
pip install -r requirements.txt
```

If no requirements file exists, install the dependencies required by the application. For a Flask application using the Python Cryptography package, these may include:

```bash
pip install Flask cryptography
```

### Step 6: Run the Application

Start the Flask application:

```bash
python app.py
```

Wait for the Flask development server to start.

### Step 7: Open the Application

Open your web browser and visit the local address displayed in the terminal.

For the default Flask development configuration, this is commonly:

```text
http://127.0.0.1:5000
```

## 🔑 Application Usage

### 1. Login
- Open the application in your browser.
- Enter your configured login credentials.
- Access the main dashboard.

### 2. Encryption
- Navigate to the Encryption section.
- Select the required encryption option.
- Upload a file from your local system.
- Perform the encryption operation.
- Save the generated encrypted output.

### 3. Decryption
- Navigate to the Decryption section.
- Select the encrypted file.
- Provide the required key or credentials.
- Execute the decryption operation.
- Retrieve the decrypted file.

### 4. Key Management
- Access the key management functionality.
- Generate or manage supported cryptographic keys.
- Use the appropriate key for the required cryptographic operation.

## 📁 Project Structure

The repository contains the application backend and frontend components, including:

```text
Secure-Key-Storage-In-Embedded-System/
│
├── app.py
├── index.html
├── style.css
├── app.js
│
└── README.md
```

*Additional files and directories may be present depending on the repository version.*

## ⚠️ Troubleshooting

**Python is not recognized**

Install Python and ensure it is added to the system PATH.

**Module not found error**

Activate the virtual environment and install the required dependencies.

**Port already in use**

Stop the other application using the port or configure a different available port.

**Login issues**

Verify the configured credentials and application configuration.

**Encryption or decryption fails**

Verify that the correct key is being used and that the selected file is valid.

## 🔒 Security Notes

- Keep cryptographic keys confidential.
- Never upload private keys, passwords, or sensitive credentials to GitHub.
- Always keep backups of important original files.
- Use the correct key for the corresponding decryption operation.
- This project is developed for academic and educational purposes.

## 🎓 Project Information

**Project Name:** Secure Key Storage in Embedded Systems

**Project Type:** Semester Project

**Domain:** Cybersecurity | Cryptography | Embedded Systems

**Repository:**  
https://github.com/talhacyberdefense-cloud/Secure-Key-Storage-In-Embedded-System

---

*Developed as part of an academic semester project to explore practical cryptography, secure key management, and embedded system security.*
