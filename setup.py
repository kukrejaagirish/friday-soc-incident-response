from setuptools import setup, find_packages

setup(
    name="friday-soc-incident-response",
    version="1.0.0",
    description="FRIDAY — Autonomous SOC Incident Response & Threat Correlation Copilot",
    author="Mr. Girish Ramesh Kukreja",
    author_email="kukrejaagirish@gmail.com",
    packages=find_packages(),
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "friday = friday.cli:main",
        ],
    },
    classifiers=[
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Operating System :: POSIX :: Linux",
    ],
)
