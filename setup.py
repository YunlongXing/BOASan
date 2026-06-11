from setuptools import find_packages, setup


setup(
    name="boasan",
    version="0.1.0",
    description="Binary Object-Aware AddressSanitizer research prototype",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[
        "capstone>=5.0.0",
        "pyelftools>=0.30",
        "networkx>=3.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "boasan=boasan.cli:main",
        ],
    },
)

