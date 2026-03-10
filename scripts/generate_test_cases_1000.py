#!/usr/bin/env python3
"""
대규모 CVE 정확성 테스트를 위한 테스트 케이스 생성
목표: 1000개+ 테스트 케이스 (7개 생태계 균등 분배)
- 사용자 14개 대상 소프트웨어 추가
- Known-CVE 시드 ~50개 (recall 측정 앵커)
- 중복 제거
- test_case_id 필드 추가
"""

import json
import random
from datetime import datetime
from pathlib import Path

# Known-CVE 시드 (ground truth 교정용 recall anchor)
# 형식: (package, version, ecosystem, [known_cves])
KNOWN_CVE_SEEDS = [
    # Maven - Log4Shell
    ("org.apache.logging.log4j:log4j-core", "2.14.0", "maven", ["CVE-2021-44228", "CVE-2021-45046"]),
    ("org.apache.logging.log4j:log4j-core", "2.0", "maven", ["CVE-2021-44228", "CVE-2021-45046"]),
    # PyPI
    ("django", "2.2.0", "pypi", ["CVE-2021-33203"]),
    ("django", "3.0.0", "pypi", ["CVE-2021-33203", "CVE-2021-31542"]),
    ("flask", "1.0.0", "pypi", ["CVE-2023-30861"]),
    ("requests", "2.20.0", "pypi", ["CVE-2023-32681"]),
    ("urllib3", "1.25.0", "pypi", ["CVE-2021-33503", "CVE-2023-45803"]),
    ("pillow", "7.0.0", "pypi", ["CVE-2021-25287", "CVE-2021-25288"]),
    ("cryptography", "3.0.0", "pypi", ["CVE-2023-49083"]),
    ("jinja2", "2.10.0", "pypi", ["CVE-2024-22195"]),
    ("certifi", "2020.12.5", "pypi", ["CVE-2023-37920"]),
    ("werkzeug", "2.0.0", "pypi", ["CVE-2023-46136"]),
    ("pyyaml", "5.1.0", "pypi", ["CVE-2020-14343"]),
    ("twisted", "20.0.0", "pypi", ["CVE-2022-21712"]),
    ("starlette", "0.14.0", "pypi", ["CVE-2023-29159"]),
    ("setuptools", "54.0", "pypi", ["CVE-2024-6345"]),
    # npm
    ("lodash", "4.17.0", "npm", ["CVE-2020-28500", "CVE-2021-23337"]),
    ("express", "4.17.0", "npm", ["CVE-2024-29041"]),
    ("axios", "0.21.0", "npm", ["CVE-2023-45857"]),
    ("jsonwebtoken", "8.5.0", "npm", ["CVE-2022-23529"]),
    ("next", "12.0.0", "npm", ["CVE-2024-34350"]),
    ("vite", "4.0.0", "npm", ["CVE-2024-23331"]),
    ("electron", "20.0.0", "npm", ["CVE-2023-44402"]),
    ("socket.io", "4.0.0", "npm", ["CVE-2024-38355"]),
    # Maven
    ("com.fasterxml.jackson.core:jackson-databind", "2.10.0", "maven", ["CVE-2020-36518"]),
    ("org.springframework.boot:spring-boot", "2.5.0", "maven", ["CVE-2022-22965"]),
    ("org.springframework:spring-framework", "5.2.0", "maven", ["CVE-2022-22965"]),
    ("mysql:mysql-connector-java", "8.0.0", "maven", ["CVE-2023-21971"]),
    ("io.netty:netty-all", "4.1.0", "maven", ["CVE-2021-21290"]),
    ("org.bouncycastle:bcprov-jdk15on", "1.60", "maven", ["CVE-2020-15522"]),
    # Go
    ("golang.org/x/crypto", "0.3.0", "golang", ["CVE-2022-27191"]),
    ("golang.org/x/net", "0.3.0", "golang", ["CVE-2022-41723"]),
    ("github.com/gin-gonic/gin", "1.7.0", "golang", ["CVE-2023-26125"]),
    ("github.com/docker/docker", "20.10.0", "golang", ["CVE-2024-21626"]),
    ("github.com/containerd/containerd", "1.5.0", "golang", ["CVE-2022-23648"]),
    # RubyGems
    ("rails", "6.0.0", "rubygems", ["CVE-2022-32224"]),
    ("nokogiri", "1.11.0", "rubygems", ["CVE-2022-24836"]),
    ("rack", "2.2.0", "rubygems", ["CVE-2022-30122"]),
    ("puma", "5.0.0", "rubygems", ["CVE-2022-24790"]),
    # Packagist
    ("guzzlehttp/guzzle", "7.0.0", "packagist", ["CVE-2022-31090"]),
    ("symfony/symfony", "5.0.0", "packagist", ["CVE-2022-24894"]),
    ("laravel/framework", "8.0.0", "packagist", ["CVE-2021-43808"]),
    # Software
    ("openssl", "1.1.1", "software", ["CVE-2022-0778"]),
    ("openssh", "8.0", "software", ["CVE-2023-38408"]),
    ("curl", "7.70.0", "software", ["CVE-2023-27534"]),
    ("nginx", "1.20.0", "software", ["CVE-2022-41741"]),
    ("docker", "20.10.0", "software", ["CVE-2024-21626"]),
    ("git", "2.30.0", "software", ["CVE-2022-41903"]),
    ("redis", "6.0", "software", ["CVE-2022-24736"]),
    ("postgresql", "13.0", "software", ["CVE-2022-1552"]),
]

# 각 생태계별 인기 패키지 목록 (실제 취약점이 있는 것들 위주)
POPULAR_PACKAGES = {
    "pypi": [
        # 웹 프레임워크
        ("django", ["2.2.0", "3.0.0", "3.1.0", "3.2.0", "4.0.0"]),
        ("flask", ["1.0.0", "1.1.0", "2.0.0", "2.1.0", "2.2.0"]),
        ("tornado", ["5.0.0", "5.1.0", "6.0.0", "6.1.0", "6.2.0"]),
        # 보안 관련
        ("cryptography", ["2.0.0", "3.0.0", "3.4.0", "37.0.0", "40.0.0"]),
        ("pyopenssl", ["19.0.0", "20.0.0", "21.0.0", "22.0.0", "23.0.0"]),
        ("requests", ["2.20.0", "2.25.0", "2.28.0", "2.30.0", "2.31.0"]),
        # 데이터 처리
        ("numpy", ["1.19.0", "1.20.0", "1.21.0", "1.22.0", "1.24.0"]),
        ("pandas", ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.5.0"]),
        ("pillow", ["7.0.0", "8.0.0", "9.0.0", "9.3.0", "10.0.0"]),
        # 암호화
        ("pyjwt", ["1.7.0", "2.0.0", "2.1.0", "2.2.0", "2.3.0"]),
        ("passlib", ["1.7.0", "1.7.1", "1.7.2", "1.7.3", "1.7.4"]),
        # XML 처리
        ("lxml", ["4.5.0", "4.6.0", "4.7.0", "4.8.0", "4.9.0"]),
        ("defusedxml", ["0.6.0", "0.7.0", "0.7.1"]),
        # 데이터베이스
        ("sqlalchemy", ["1.3.0", "1.4.0", "1.4.40", "2.0.0", "2.0.10"]),
        ("psycopg2", ["2.8.0", "2.9.0", "2.9.5"]),
        # 네트워크
        ("urllib3", ["1.25.0", "1.26.0", "1.26.10", "2.0.0", "2.0.5"]),
        ("aiohttp", ["3.7.0", "3.8.0", "3.8.5", "3.9.0"]),
        # 템플릿
        ("jinja2", ["2.10.0", "2.11.0", "3.0.0", "3.1.0"]),
        # YAML
        ("pyyaml", ["5.1.0", "5.3.0", "5.4.0", "6.0.0"]),
        # 기타
        ("twisted", ["20.0.0", "21.0.0", "22.0.0", "23.0.0"]),
        ("werkzeug", ["1.0.0", "2.0.0", "2.1.0", "2.2.0", "2.3.0"]),
        ("gunicorn", ["20.0.0", "20.1.0", "21.0.0", "21.2.0"]),
        ("celery", ["4.4.0", "5.0.0", "5.1.0", "5.2.0", "5.3.0"]),
        ("redis", ["3.5.0", "4.0.0", "4.1.0", "4.2.0", "4.5.0"]),
        ("protobuf", ["3.15.0", "3.18.0", "3.20.0", "4.21.0", "4.23.0"]),
        ("grpcio", ["1.30.0", "1.40.0", "1.50.0", "1.55.0", "1.60.0"]),
        ("fastapi", ["0.60.0", "0.70.0", "0.80.0", "0.90.0", "0.100.0"]),
        ("starlette", ["0.14.0", "0.16.0", "0.20.0", "0.25.0", "0.30.0"]),
        ("uvicorn", ["0.15.0", "0.18.0", "0.20.0", "0.22.0", "0.24.0"]),
        ("pydantic", ["1.7.0", "1.8.0", "1.10.0", "2.0.0", "2.5.0"]),
        # 추가
        ("boto3", ["1.17.0", "1.20.0", "1.25.0", "1.28.0", "1.34.0"]),
        ("botocore", ["1.20.0", "1.23.0", "1.28.0", "1.31.0", "1.34.0"]),
        ("awscli", ["1.19.0", "1.22.0", "1.27.0", "1.30.0", "1.32.0"]),
        ("google-api-python-client", ["2.0.0", "2.20.0", "2.50.0", "2.80.0", "2.100.0"]),
        ("google-auth", ["2.0.0", "2.10.0", "2.20.0", "2.25.0", "2.30.0"]),
        ("azure-storage-blob", ["12.0.0", "12.5.0", "12.10.0", "12.15.0", "12.19.0"]),
        ("azure-identity", ["1.0.0", "1.5.0", "1.10.0", "1.13.0", "1.15.0"]),
        ("s3transfer", ["0.5.0", "0.6.0", "0.7.0", "0.8.0", "0.9.0"]),
        ("scipy", ["1.5.0", "1.7.0", "1.9.0", "1.11.0", "1.12.0"]),
        ("matplotlib", ["3.3.0", "3.5.0", "3.7.0", "3.8.0", "3.9.0"]),
        ("scikit-learn", ["0.24.0", "1.0.0", "1.1.0", "1.2.0", "1.3.0"]),
        ("tensorflow", ["2.4.0", "2.6.0", "2.8.0", "2.10.0", "2.15.0"]),
        ("torch", ["1.8.0", "1.10.0", "1.12.0", "2.0.0", "2.2.0"]),
        ("keras", ["2.6.0", "2.8.0", "2.10.0", "2.12.0", "2.15.0"]),
        ("opencv-python", ["4.5.0", "4.6.0", "4.7.0", "4.8.0", "4.9.0"]),
        ("beautifulsoup4", ["4.9.0", "4.10.0", "4.11.0", "4.12.0"]),
        ("selenium", ["3.141.0", "4.0.0", "4.5.0", "4.10.0", "4.18.0"]),
        ("pytest", ["6.0.0", "6.2.0", "7.0.0", "7.2.0", "7.4.0"]),
        ("coverage", ["5.0", "5.5", "6.0", "6.5", "7.0"]),
        ("black", ["20.8b1", "21.0", "22.0", "23.0", "24.0"]),
        ("mypy", ["0.800", "0.900", "0.950", "0.990", "1.8.0"]),
        ("pylint", ["2.7.0", "2.10.0", "2.15.0", "2.17.0", "3.0.0"]),
        ("flake8", ["3.9.0", "4.0.0", "5.0.0", "6.0.0", "7.0.0"]),
        ("isort", ["5.7.0", "5.10.0", "5.12.0", "5.13.0"]),
        ("virtualenv", ["20.4.0", "20.10.0", "20.15.0", "20.20.0", "20.25.0"]),
        ("pip", ["21.0", "22.0", "22.3", "23.0", "24.0"]),
        ("setuptools", ["54.0", "58.0", "62.0", "67.0", "69.0"]),
        ("wheel", ["0.36", "0.37", "0.38", "0.40", "0.42"]),
        ("packaging", ["20.9", "21.0", "21.3", "22.0", "23.0"]),
        ("toml", ["0.10.0", "0.10.2"]),
        ("click", ["7.1.0", "8.0.0", "8.1.0"]),
        ("rich", ["10.0", "12.0", "13.0", "13.5", "13.7"]),
        ("typer", ["0.4.0", "0.7.0", "0.9.0"]),
        ("attrs", ["20.3.0", "21.0", "22.0", "22.2.0", "23.0"]),
        ("python-dateutil", ["2.8.0", "2.8.1", "2.8.2"]),
        ("pytz", ["2021.1", "2022.1", "2023.3", "2024.1"]),
        ("six", ["1.15.0", "1.16.0"]),
        ("certifi", ["2020.12.5", "2021.10.8", "2022.12.7", "2023.7.22", "2024.2.2"]),
        ("charset-normalizer", ["2.0.0", "2.1.0", "3.0.0", "3.3.0", "3.4.0"]),
        ("idna", ["3.1", "3.2", "3.3", "3.4", "3.6"]),
    ],

    "npm": [
        # 웹 프레임워크
        ("express", ["4.17.0", "4.17.1", "4.18.0", "4.18.1", "4.18.2"]),
        ("next", ["10.0.0", "11.0.0", "12.0.0", "13.0.0", "14.0.0"]),
        ("react", ["16.13.0", "17.0.0", "17.0.2", "18.0.0", "18.2.0"]),
        ("vue", ["2.6.0", "3.0.0", "3.1.0", "3.2.0", "3.3.0"]),
        ("angular", ["11.0.0", "12.0.0", "13.0.0", "14.0.0", "15.0.0"]),
        # 보안 관련
        ("jsonwebtoken", ["8.5.0", "9.0.0"]),
        ("bcrypt", ["5.0.0", "5.1.0"]),
        ("helmet", ["4.0.0", "5.0.0", "6.0.0", "7.0.0"]),
        ("cors", ["2.8.4", "2.8.5"]),
        # 빌드 도구
        ("webpack", ["5.0.0", "5.50.0", "5.70.0", "5.80.0", "5.90.0"]),
        ("vite", ["2.0.0", "3.0.0", "4.0.0", "4.4.0", "5.0.0"]),
        ("rollup", ["2.0.0", "2.50.0", "2.70.0", "3.0.0", "4.0.0"]),
        # 테스트
        ("jest", ["26.0.0", "27.0.0", "28.0.0", "29.0.0", "29.7.0"]),
        ("mocha", ["8.0.0", "9.0.0", "10.0.0", "10.2.0"]),
        # 유틸리티
        ("lodash", ["4.17.0", "4.17.15", "4.17.20", "4.17.21"]),
        ("axios", ["0.21.0", "0.21.1", "0.27.0", "1.0.0", "1.6.0"]),
        ("underscore", ["1.12.0", "1.13.0", "1.13.1", "1.13.6"]),
        # 데이터베이스
        ("mongoose", ["5.10.0", "6.0.0", "6.5.0", "7.0.0", "8.0.0"]),
        ("sequelize", ["6.0.0", "6.10.0", "6.20.0", "6.35.0"]),
        # 기타
        ("socket.io", ["4.0.0", "4.4.0", "4.5.0", "4.6.0", "4.7.0"]),
        ("nodemon", ["2.0.0", "2.0.15", "2.0.20", "3.0.0", "3.0.2"]),
        ("typescript", ["4.0.0", "4.5.0", "4.9.0", "5.0.0", "5.3.0"]),
        ("eslint", ["7.0.0", "8.0.0", "8.20.0", "8.50.0", "8.56.0"]),
        ("prettier", ["2.0.0", "2.5.0", "2.8.0", "3.0.0", "3.2.0"]),
        ("graphql", ["15.0.0", "16.0.0", "16.5.0", "16.8.0"]),
        ("apollo-server", ["2.0.0", "3.0.0", "3.10.0", "4.0.0"]),
        ("prisma", ["3.0.0", "4.0.0", "4.10.0", "5.0.0", "5.7.0"]),
        ("electron", ["12.0.0", "15.0.0", "20.0.0", "25.0.0", "28.0.0"]),
        ("npm", ["7.0.0", "8.0.0", "9.0.0", "10.0.0", "10.2.0"]),
        # 추가
        ("yargs", ["16.0.0", "17.0.0", "17.5.0", "17.7.0"]),
        ("commander", ["7.0.0", "8.0.0", "9.0.0", "10.0.0", "11.0.0"]),
        ("chalk", ["4.0.0", "4.1.0", "5.0.0", "5.3.0"]),
        ("inquirer", ["8.0.0", "8.2.0", "9.0.0", "9.2.0"]),
        ("ora", ["5.0.0", "5.4.0", "6.0.0", "7.0.0"]),
        ("glob", ["7.1.0", "8.0.0", "9.0.0", "10.0.0"]),
        ("rimraf", ["3.0.0", "4.0.0", "5.0.0"]),
        ("fs-extra", ["9.0.0", "10.0.0", "11.0.0", "11.2.0"]),
        ("dotenv", ["10.0.0", "16.0.0", "16.3.0"]),
        ("debug", ["4.3.0", "4.3.3", "4.3.4"]),
    ],

    "maven": [
        # 스프링
        ("org.springframework:spring-framework", ["5.0.0", "5.2.0", "5.3.0", "5.3.20", "6.0.0"]),
        ("org.springframework.boot:spring-boot", ["2.0.0", "2.5.0", "2.7.0", "3.0.0", "3.2.0"]),
        ("org.springframework.security:spring-security", ["5.0.0", "5.5.0", "5.7.0", "5.8.0", "6.0.0"]),
        # 로깅
        ("org.apache.logging.log4j:log4j-core", ["2.0", "2.13.0", "2.14.0", "2.17.0", "2.20.0"]),
        ("ch.qos.logback:logback-classic", ["1.2.0", "1.2.10", "1.3.0", "1.4.0"]),
        # JSON
        ("com.fasterxml.jackson.core:jackson-databind", ["2.10.0", "2.12.0", "2.13.0", "2.14.0", "2.15.0"]),
        ("com.google.code.gson:gson", ["2.8.0", "2.8.5", "2.9.0", "2.10.0", "2.10.1"]),
        # 데이터베이스
        ("mysql:mysql-connector-java", ["8.0.0", "8.0.20", "8.0.28", "8.0.33"]),
        ("org.postgresql:postgresql", ["42.0.0", "42.2.0", "42.3.0", "42.5.0", "42.7.0"]),
        ("com.zaxxer:HikariCP", ["3.4.0", "4.0.0", "5.0.0"]),
        # 네트워크
        ("org.apache.httpcomponents:httpclient", ["4.5.0", "4.5.10", "4.5.13"]),
        ("org.apache.httpcomponents.client5:httpclient5", ["5.0.0", "5.1.0", "5.2.0", "5.3.0"]),
        # 보안
        ("org.bouncycastle:bcprov-jdk15on", ["1.60", "1.68", "1.70", "1.77"]),
        # Apache Commons
        ("commons-io:commons-io", ["2.6", "2.8.0", "2.11.0", "2.15.0"]),
        ("org.apache.commons:commons-lang3", ["3.10", "3.12.0"]),
        ("commons-codec:commons-codec", ["1.14", "1.15", "1.16.0"]),
        # 기타
        ("org.projectlombok:lombok", ["1.18.0", "1.18.20", "1.18.30"]),
        ("org.mapstruct:mapstruct", ["1.4.0", "1.5.0", "1.5.5"]),
        ("io.netty:netty-all", ["4.1.0", "4.1.50", "4.1.80", "4.1.100"]),
        ("io.vertx:vertx-core", ["4.0.0", "4.2.0", "4.3.0", "4.4.0", "4.5.0"]),
        ("org.quartz-scheduler:quartz", ["2.3.0", "2.3.2"]),
        ("com.squareup.okhttp3:okhttp", ["4.0.0", "4.5.0", "4.9.0", "4.11.0", "4.12.0"]),
        ("com.squareup.retrofit2:retrofit", ["2.7.0", "2.9.0"]),
        ("io.reactivex.rxjava3:rxjava", ["3.0.0", "3.1.0", "3.1.8"]),
        ("org.apache.kafka:kafka-clients", ["2.7.0", "3.0.0", "3.3.0", "3.5.0", "3.6.0"]),
        ("org.elasticsearch.client:elasticsearch-rest-high-level-client", ["7.10.0", "7.15.0", "7.17.0"]),
        ("co.elastic.clients:elasticsearch-java", ["8.0.0", "8.5.0", "8.11.0"]),
        ("io.micronaut:micronaut-core", ["3.0.0", "3.5.0", "3.9.0", "4.0.0", "4.2.0"]),
        ("io.quarkus:quarkus-core", ["2.0.0", "2.10.0", "2.16.0", "3.0.0", "3.6.0"]),
        ("org.hibernate:hibernate-core", ["5.4.0", "5.6.0", "6.0.0", "6.2.0", "6.4.0"]),
    ],

    "golang": [
        # 웹 프레임워크
        ("github.com/gin-gonic/gin", ["1.7.0", "1.8.0", "1.9.0", "1.9.1"]),
        ("github.com/gorilla/mux", ["1.7.0", "1.8.0", "1.8.1"]),
        ("github.com/labstack/echo/v4", ["4.1.0", "4.5.0", "4.9.0", "4.11.0"]),
        # 데이터베이스
        ("github.com/go-pg/pg", ["8.0.0", "9.0.0", "10.0.0"]),
        ("gorm.io/gorm", ["1.20.0", "1.23.0", "1.24.0", "1.25.0"]),
        ("github.com/jmoiron/sqlx", ["1.3.0", "1.3.5"]),
        # 유틸리티
        ("github.com/spf13/cobra", ["1.1.0", "1.3.0", "1.5.0", "1.7.0", "1.8.0"]),
        ("github.com/spf13/viper", ["1.7.0", "1.10.0", "1.15.0", "1.17.0", "1.18.0"]),
        ("github.com/go-playground/validator", ["10.0.0", "10.10.0", "10.14.0", "10.16.0"]),
        # gRPC
        ("google.golang.org/grpc", ["1.30.0", "1.40.0", "1.50.0", "1.55.0", "1.60.0"]),
        ("github.com/grpc-ecosystem/grpc-gateway", ["2.5.0", "2.10.0", "2.15.0", "2.18.0"]),
        # 로깅
        ("go.uber.org/zap", ["1.16.0", "1.20.0", "1.24.0", "1.26.0"]),
        ("github.com/sirupsen/logrus", ["1.7.0", "1.8.0", "1.9.0", "1.9.3"]),
        # Kubernetes
        ("k8s.io/client-go", ["0.20.0", "0.23.0", "0.26.0", "0.28.0", "0.29.0"]),
        ("k8s.io/apimachinery", ["0.20.0", "0.23.0", "0.26.0", "0.28.0", "0.29.0"]),
        # AWS
        ("github.com/aws/aws-sdk-go", ["1.35.0", "1.40.0", "1.45.0", "1.50.0", "1.55.0"]),
        ("github.com/aws/aws-sdk-go-v2", ["1.0.0", "1.15.0", "1.20.0", "1.25.0"]),
        # Docker
        ("github.com/docker/docker", ["20.10.0", "23.0.0", "24.0.0", "25.0.0"]),
        ("github.com/containerd/containerd", ["1.5.0", "1.6.0", "1.7.0"]),
        # 암호화
        ("golang.org/x/crypto", ["0.0.0-20201012173705", "0.3.0", "0.10.0", "0.18.0", "0.20.0"]),
        ("golang.org/x/net", ["0.0.0-20201010224723", "0.3.0", "0.10.0", "0.18.0", "0.20.0"]),
        # 기타
        ("github.com/prometheus/client_golang", ["1.10.0", "1.13.0", "1.16.0", "1.18.0"]),
        ("github.com/uber-go/fx", ["1.13.0", "1.18.0", "1.20.0"]),
        ("github.com/golang/protobuf", ["1.4.0", "1.5.0", "1.5.3"]),
        ("google.golang.org/protobuf", ["1.26.0", "1.28.0", "1.31.0", "1.32.0"]),
        ("github.com/rs/zerolog", ["1.20.0", "1.26.0", "1.30.0", "1.32.0"]),
        ("github.com/julienschmidt/httprouter", ["1.3.0", "1.4.0"]),
        ("github.com/go-chi/chi", ["4.0.0", "5.0.0", "5.0.8"]),
        ("github.com/lib/pq", ["1.9.0", "1.10.0", "1.10.9"]),
        ("github.com/go-sql-driver/mysql", ["1.5.0", "1.6.0", "1.7.0", "1.7.1"]),
    ],

    "rubygems": [
        # 웹 프레임워크
        ("rails", ["6.0.0", "6.1.0", "7.0.0", "7.1.0"]),
        ("sinatra", ["2.1.0", "2.2.0", "3.0.0", "3.1.0"]),
        # 데이터베이스
        ("activerecord", ["6.0.0", "6.1.0", "7.0.0", "7.1.0"]),
        ("pg", ["1.2.0", "1.3.0", "1.4.0", "1.5.0"]),
        ("mysql2", ["0.5.0", "0.5.3", "0.5.4"]),
        # 보안
        ("devise", ["4.7.0", "4.8.0", "4.9.0"]),
        ("bcrypt", ["3.1.0", "3.1.16", "3.1.18"]),
        ("jwt", ["2.2.0", "2.4.0", "2.7.0"]),
        # HTTP
        ("httparty", ["0.18.0", "0.20.0", "0.21.0"]),
        ("faraday", ["1.0.0", "1.8.0", "2.0.0", "2.7.0"]),
        ("rest-client", ["2.0.0", "2.1.0"]),
        # JSON
        ("json", ["2.5.0", "2.6.0", "2.7.0"]),
        ("multi_json", ["1.15.0"]),
        # 기타
        ("puma", ["5.0.0", "5.5.0", "6.0.0", "6.4.0"]),
        ("sidekiq", ["6.0.0", "6.4.0", "6.5.0", "7.0.0"]),
        ("redis", ["4.5.0", "4.8.0", "5.0.0"]),
        ("nokogiri", ["1.11.0", "1.13.0", "1.15.0", "1.16.0"]),
        ("loofah", ["2.12.0", "2.20.0", "2.22.0"]),
        ("rack", ["2.2.0", "2.2.6", "3.0.0"]),
        ("omniauth", ["2.0.0", "2.1.0"]),
        ("rack-proxy", ["0.7.0", "0.7.2"]),
    ],

    "packagist": [
        # 웹 프레임워크
        ("laravel/framework", ["8.0.0", "9.0.0", "10.0.0"]),
        ("symfony/symfony", ["5.0.0", "5.4.0", "6.0.0", "6.3.0"]),
        ("slim/slim", ["4.0.0", "4.9.0", "4.11.0"]),
        # HTTP
        ("guzzlehttp/guzzle", ["7.0.0", "7.4.0", "7.5.0", "7.8.0"]),
        # 데이터베이스
        ("doctrine/orm", ["2.8.0", "2.10.0", "2.13.0", "2.15.0"]),
        ("illuminate/database", ["8.0.0", "9.0.0", "10.0.0"]),
        # 템플릿
        ("twig/twig", ["3.0.0", "3.4.0", "3.7.0", "3.8.0"]),
        ("phpunit/phpunit", ["9.0.0", "9.5.0", "10.0.0", "10.4.0"]),
        # 보안
        ("phpseclib/phpseclib", ["2.0.0", "2.0.30", "3.0.0", "3.0.18"]),
        # 기타
        ("monolog/monolog", ["2.2.0", "2.8.0", "2.9.0", "3.0.0"]),
        ("nesbot/carbon", ["2.40.0", "2.60.0", "2.70.0"]),
        ("vlucas/phpdotenv", ["5.0.0", "5.4.0", "5.5.0"]),
        ("ramsey/uuid", ["4.0.0", "4.2.0", "4.7.0"]),
        ("psr/log", ["1.1.0", "2.0.0", "3.0.0"]),
        ("composer/composer", ["2.0.0", "2.2.0", "2.5.0", "2.6.0"]),
        ("psy/psysh", ["0.10.0", "0.11.0", "0.12.0"]),
        ("mockery/mockery", ["1.4.0", "1.5.0", "1.6.0"]),
        ("webmozart/assert", ["1.10.0", "1.11.0"]),
    ],

    "software": [
        # 브라우저
        ("chrome", ["90.0", "100.0", "110.0", "120.0"]),
        ("firefox", ["85.0", "100.0", "110.0", "120.0"]),
        # 서버
        ("apache", ["2.4.46", "2.4.50", "2.4.54", "2.4.57", "2.4.58"]),
        ("nginx", ["1.20.0", "1.22.0", "1.24.0", "1.25.0"]),
        ("openssh", ["8.0", "8.5", "8.9", "9.0", "9.6"]),
        # 데이터베이스
        ("mysql", ["8.0.0", "8.0.20", "8.0.30", "8.0.35"]),
        ("postgresql", ["13.0", "14.0", "15.0", "16.0"]),
        ("redis", ["6.0", "6.2", "7.0", "7.2"]),
        # 컨테이너 — 사용자 14개 대상 중
        ("docker", ["20.10.0", "23.0.0", "24.0.0", "25.0.0", "28.1.1"]),
        ("containerd", ["1.5.0", "1.6.0", "1.7.0"]),
        ("runc", ["1.0.0", "1.1.0", "1.1.10"]),
        # 가상화
        ("qemu", ["5.0", "6.0", "7.0", "8.0"]),
        ("virtualbox", ["6.1.0", "6.1.30", "7.0.0", "7.0.10"]),
        # 런타임
        ("node", ["14.0.0", "16.0.0", "18.0.0", "20.0.0"]),
        ("python", ["3.8.0", "3.9.0", "3.10.0", "3.11.0", "3.12.0"]),
        ("java", ["11.0.0", "17.0.0", "21.0.0"]),
        ("ruby", ["2.7.0", "3.0.0", "3.1.0", "3.2.0"]),
        # 네트워크
        ("curl", ["7.70.0", "7.80.0", "8.0.0", "8.4.0", "8.5.0"]),
        ("wget", ["1.20", "1.21", "1.21.3"]),
        ("openssl", ["1.1.0", "1.1.1", "3.0.0", "3.0.10", "3.1.0"]),
        # 압축
        ("zlib", ["1.2.11", "1.2.12", "1.3.0"]),
        ("xz", ["5.2.0", "5.2.5", "5.4.0"]),
        # 기타
        ("sudo", ["1.9.0", "1.9.10", "1.9.15"]),
        ("git", ["2.30.0", "2.35.0", "2.40.0", "2.43.0"]),
        ("bash", ["5.0", "5.1", "5.2"]),
        ("zsh", ["5.8", "5.9"]),
        ("tmux", ["3.0", "3.2", "3.3"]),
        ("vim", ["8.2", "9.0", "9.1"]),
        # 사용자 14개 대상 추가
        ("airflow", ["2.5.0", "2.8.0", "2.11.0"]),
        ("jenkins", ["2.400", "2.414.3", "2.426.1"]),
        ("grafana", ["9.0.0", "10.0.0", "10.2.0"]),
        ("prometheus", ["2.40.0", "2.45.0", "2.48.0"]),
        ("elasticsearch", ["7.17.0", "8.0.0", "8.11.0"]),
        ("mongodb", ["5.0.0", "6.0.0", "7.0.0"]),
        ("kafka", ["3.0.0", "3.5.0", "3.6.0"]),
        ("haproxy", ["2.6.0", "2.8.0", "2.9.0"]),
        ("envoy", ["1.25.0", "1.27.0", "1.28.0"]),
        ("traefik", ["2.10.0", "2.11.0", "3.0.0"]),
        ("consul", ["1.15.0", "1.16.0", "1.17.0"]),
        ("vault", ["1.13.0", "1.14.0", "1.15.0"]),
        ("terraform", ["1.5.0", "1.6.0", "1.7.0"]),
        ("ansible", ["2.14.0", "2.15.0", "2.16.0"]),
    ],
}


def generate_test_cases():
    """생태계별 균등 분배 테스트 케이스 생성 (중복 제거, known_cves 시드 포함)"""

    # 목표: 총 1000개 이상
    targets = {
        "pypi": 300,
        "npm": 200,
        "maven": 150,
        "golang": 150,
        "rubygems": 100,
        "packagist": 50,
        "software": 50,
    }

    # 1단계: Known-CVE 시드를 먼저 등록 (ecosystem별로 분류)
    seed_lookup = {}  # (ecosystem, package, version) -> known_cves
    for pkg, ver, eco, cves in KNOWN_CVE_SEEDS:
        seed_lookup[(eco, pkg, ver)] = cves

    test_cases = []
    seen = set()  # 중복 방지: (ecosystem, package, version)

    for ecosystem, target_count in targets.items():
        packages = POPULAR_PACKAGES.get(ecosystem, [])
        if not packages:
            continue

        ecosystem_cases = []
        cases_per_package = max(1, target_count // len(packages))

        for package_name, versions in packages:
            available_versions = versions.copy()
            random.shuffle(available_versions)

            selected_versions = available_versions[:cases_per_package]

            for version in selected_versions:
                key = (ecosystem, package_name, version)
                if key in seen:
                    continue
                seen.add(key)

                test_case = {
                    "ecosystem": ecosystem,
                    "package": package_name,
                    "version": version,
                    "expected_cves": "unknown",
                }

                # known_cves 시드 추가
                known = seed_lookup.get(key)
                if known:
                    test_case["known_cves"] = known

                ecosystem_cases.append(test_case)

        # Known-CVE 시드 중 아직 미포함된 것 추가
        for (eco, pkg, ver), cves in seed_lookup.items():
            if eco != ecosystem:
                continue
            key = (eco, pkg, ver)
            if key in seen:
                continue
            seen.add(key)
            ecosystem_cases.append({
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "expected_cves": "unknown",
                "known_cves": cves,
            })

        # 목표 개수에 맞게 조정
        if len(ecosystem_cases) > target_count:
            # known_cves가 있는 케이스는 보존
            seeded = [tc for tc in ecosystem_cases if "known_cves" in tc]
            non_seeded = [tc for tc in ecosystem_cases if "known_cves" not in tc]
            random.shuffle(non_seeded)
            ecosystem_cases = seeded + non_seeded[:target_count - len(seeded)]
        elif len(ecosystem_cases) < target_count:
            # 부족하면 패키지에서 추가 버전 선택
            for package_name, versions in packages:
                if len(ecosystem_cases) >= target_count:
                    break
                for version in versions:
                    key = (ecosystem, package_name, version)
                    if key not in seen:
                        seen.add(key)
                        ecosystem_cases.append({
                            "ecosystem": ecosystem,
                            "package": package_name,
                            "version": version,
                            "expected_cves": "unknown",
                        })
                        if len(ecosystem_cases) >= target_count:
                            break

        test_cases.extend(ecosystem_cases)
        print(f"{ecosystem}: {len(ecosystem_cases)}개 생성")

    # 랜덤 섞기
    random.shuffle(test_cases)

    # test_case_id 부여
    for i, tc in enumerate(test_cases):
        tc["id"] = i + 1

    return test_cases


def save_test_cases(test_cases, output_dir):
    """테스트 케이스 저장"""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    # 시드 통계
    seed_count = len([tc for tc in test_cases if "known_cves" in tc])

    # 전체 목록
    with open(output_path / "test_cases_1000.json", "w", encoding="utf-8") as f:
        json.dump({
            "generated_at": datetime.now().isoformat(),
            "total_count": len(test_cases),
            "seed_count": seed_count,
            "ecosystems": {
                eco: len([tc for tc in test_cases if tc["ecosystem"] == eco])
                for eco in sorted(set(tc["ecosystem"] for tc in test_cases))
            },
            "test_cases": test_cases,
        }, f, indent=2, ensure_ascii=False)

    # 생태계별 분리
    for ecosystem in set(tc["ecosystem"] for tc in test_cases):
        eco_cases = [tc for tc in test_cases if tc["ecosystem"] == ecosystem]
        with open(output_path / f"test_cases_{ecosystem}.json", "w", encoding="utf-8") as f:
            json.dump(eco_cases, f, indent=2, ensure_ascii=False)

    # CSV 형식 (스캔용)
    with open(output_path / "test_cases_1000.csv", "w", encoding="utf-8") as f:
        f.write("id,ecosystem,package,version\n")
        for tc in test_cases:
            f.write(f"{tc['id']},{tc['ecosystem']},{tc['package']},{tc['version']}\n")

    print(f"\n총 {len(test_cases)}개 테스트 케이스 생성 완료 (시드: {seed_count}개)")
    print(f"저장 위치: {output_path}")


if __name__ == "__main__":
    random.seed(42)  # 재현 가능성
    test_cases = generate_test_cases()
    save_test_cases(test_cases, "/tmp/cve_test_cases")
