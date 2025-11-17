#!/usr/bin/env python3

from setuptools import setup, find_packages
import os

def read(fname):
    try:
        return open(os.path.join(os.path.dirname(__file__), fname)).read()
    except:
        return ""

setup(
    name='lsaids',
    version='1.0.0',
    author='Kyle Thompson',
    author_email='lsaidsopensource@gmail.com',
    description='Linux security auditing and monitoring tool',
    long_description=read('README.md'),
    long_description_content_type='text/markdown',
    url='https://github.com/KyleWhatever/lsaids',
    packages=['src'],
    keywords='security audit linux monitoring stig nist cis',
    python_requires='>=3.7',
    install_requires=[
        'colorama>=0.4.6',
        'tabulate>=0.9.0',
        'psutil>=5.9.0',
    ],
    extras_require={
        'dev': [
            'pytest>=7.0.0',
            'black>=22.0.0',
            'flake8>=5.0.0',
        ],
    },
    entry_points={
        'console_scripts': [
            'lsaids=src.lsaids:main',
        ],
    },
    include_package_data=True,
    zip_safe=False,
)