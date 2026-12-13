"""Tests of the graph itself. They import `langgraph`, so they run inside the agent image:

    docker build --target test -f deploy/local/Dockerfile.demo-agent .

fakes.py does not import `langgraph`; the host tests (../tests) use it too.
"""
