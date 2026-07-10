# FPGA SHA-256 Miner Accelerator for PYNQ-Z2

**Final Degree Project** - Implementation of a Bitcoin Proof-of-Work accelerator on the PYNQ-Z2 platform.

This repository contains the hardware and software sources for a SHA-256 hashing accelerator. The accelerator is designed using Vitis HLS and integrated into a PYNQ-Z2 overlay for the Zynq-7000 SoC (XC7Z020).

## Overview

This project implements a Bitcoin mining accelerator on the PYNQ-Z2 FPGA development board. The design leverages High-Level Synthesis (HLS) to create a custom SHA-256 hardware kernel, which is then integrated into a PYNQ overlay to be controlled from the ARM Cortex-A9 processor.

The primary goal is to present the relevant reports generated while in development and the tests executed to validate the correct functioning of the code.

## Key Features

- HLS-based SHA-256 C code
- AXI-Lite interface
- PYNQ integration
- Validation against software implementation

## Acknowledgments

This work is heavily dependant on the open-source project **[rkharris12/fpga_bitcoin_miner](https://github.com/rkharris12/fpga_bitcoin_miner)** (2021) which served as the base to verify the proper execution during development.