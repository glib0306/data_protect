from setuptools import find_packages, setup

setup(
    name='dpls',
    version='1.0.0',
    description='DPLS security core and client SDK (byte-compatible with the DPLS TypeScript implementation)',
    packages=find_packages(exclude=['tests']),
    python_requires='>=3.7',
    install_requires=['cryptography>=41', 'argon2-cffi>=21.3'],
    extras_require={'sqlcipher': ['sqlcipher3-wheels>=0.5']},
    entry_points={'console_scripts': ['dpls-py=dpls.__main__:main']},
)
