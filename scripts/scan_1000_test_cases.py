#!/usr/bin/env python3
"""
대규모 CVE 정확성 테스트 - CVE 스캔 실행
1000개+ 테스트 케이스 스캔 및 결과 저장
"""

import json
import sys
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any
import traceback

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cve_sources.nvd_api import NVDClient
from cve_sources.osv_api import OSVClient
from cve_sources.github_advisory import GitHubAdvisoryClient
from utils.version_compare import VersionComparator
from utils.version_filter import filter_cves_by_version


class BatchCVEScanner:
    """대규모 CVE 스캐너"""
    
    def __init__(self, output_dir: str = "/tmp/cve_test_results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # API 클라이언트 초기화
        self.nvd_client = NVDClient(quiet=True, max_retries=3)
        self.osv_client = OSVClient(quiet=True, max_retries=3)
        self.github_client = GitHubAdvisoryClient(quiet=True, max_retries=3)
        self.version_comparator = VersionComparator()
        
        # 결과 저장
        self.results = []
        self.errors = []
        
        # 체크포인트 파일
        self.checkpoint_file = self.output_dir / "scan_checkpoint.json"
        self.results_file = self.output_dir / "scan_results_partial.json"
        
    def load_test_cases(self, test_cases_file: str) -> List[Dict]:
        """테스트 케이스 로드"""
        with open(test_cases_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return data.get('test_cases', [])
    
    def load_checkpoint(self) -> int:
        """체크포인트에서 진행 상황 로드"""
        if self.checkpoint_file.exists():
            with open(self.checkpoint_file, 'r') as f:
                checkpoint = json.load(f)
                self.results = checkpoint.get('results', [])
                self.errors = checkpoint.get('errors', [])
                return checkpoint.get('last_index', 0)
        return 0
    
    def save_checkpoint(self, last_index: int):
        """진행 상황 체크포인트 저장"""
        checkpoint = {
            'last_index': last_index,
            'results': self.results,
            'errors': self.errors,
            'timestamp': datetime.now().isoformat()
        }
        with open(self.checkpoint_file, 'w', encoding='utf-8') as f:
            json.dump(checkpoint, f, indent=2, ensure_ascii=False)
        
        # 중간 결과도 저장
        with open(self.results_file, 'w', encoding='utf-8') as f:
            json.dump({
                'scanned_count': len(self.results),
                'error_count': len(self.errors),
                'results': self.results,
                'errors': self.errors,
                'timestamp': datetime.now().isoformat()
            }, f, indent=2, ensure_ascii=False)
    
    def scan_single_package(self, test_case: Dict) -> Dict[str, Any]:
        """단일 패키지 CVE 스캔"""
        ecosystem = test_case['ecosystem']
        package = test_case['package']
        version = test_case['version']
        
        # 생태계 매핑
        ecosystem_map = {
            'pypi': 'PyPI',
            'npm': 'npm',
            'maven': 'Maven',
            'golang': 'Go',
            'rubygems': 'RubyGems',
            'packagist': 'Packagist',
            'software': None  # Independent software
        }
        
        mapped_ecosystem = ecosystem_map.get(ecosystem, ecosystem)
        
        all_cves = []
        
        try:
            # 1. NVD 검색
            nvd_cves = self.nvd_client.search_cves(package, version, mapped_ecosystem)
            if nvd_cves:
                all_cves.extend(nvd_cves)
        except Exception as e:
            pass  # NVD 실패해도 계속 진행
        
        time.sleep(0.7)  # NVD rate limit (API key 없이: 5 requests/30s)
        
        try:
            # 2. OSV 검색
            osv_cves = self.osv_client.search_cves(package, version, mapped_ecosystem)
            if osv_cves:
                all_cves.extend(osv_cves)
        except Exception as e:
            pass
        
        time.sleep(0.3)  # OSV rate limit
        
        try:
            # 3. GitHub Advisory 검색 (npm, PyPI, Maven, RubyGems, Packagist)
            if ecosystem in ['npm', 'pypi', 'maven', 'rubygems', 'packagist']:
                github_cves = self.github_client.search_cves(package, version, mapped_ecosystem)
                if github_cves:
                    all_cves.extend(github_cves)
        except Exception as e:
            pass
        
        # 중복 제거
        seen_cve_ids = set()
        unique_cves = []
        for cve in all_cves:
            cve_id = cve.get('cve_id') or cve.get('id')
            if cve_id and cve_id not in seen_cve_ids:
                seen_cve_ids.add(cve_id)
                unique_cves.append(cve)
        
        # 버전 필터링
        filtered_cves = filter_cves_by_version(unique_cves, version, package)
        
        return {
            'ecosystem': ecosystem,
            'package': package,
            'version': version,
            'total_cves_found': len(all_cves),
            'unique_cves': len(unique_cves),
            'filtered_cves': len(filtered_cves),
            'cves': filtered_cves,
            'cve_ids': [c.get('cve_id') or c.get('id') for c in filtered_cves]
        }
    
    def run_batch_scan(self, test_cases_file: str, batch_size: int = 50):
        """대규모 배치 스캔 실행"""
        print(f"📂 테스트 케이스 로드 중...")
        test_cases = self.load_test_cases(test_cases_file)
        total_count = len(test_cases)
        
        print(f"✅ {total_count}개 테스트 케이스 로드 완료")
        
        # 체크포인트 확인
        start_index = self.load_checkpoint()
        if start_index > 0:
            print(f"🔄 체크포인트에서 재개: {start_index}번째부터")
        
        print(f"\n🔍 CVE 스캔 시작...")
        print(f"   - 배치 크기: {batch_size}")
        print(f"   - 시작 인덱스: {start_index}")
        print(f"   - 남은 테스트 케이스: {total_count - start_index}")
        print()
        
        start_time = time.time()
        
        try:
            for i in range(start_index, total_count):
                test_case = test_cases[i]
                
                # 진행 상황 표시
                if (i + 1) % 10 == 0:
                    elapsed = time.time() - start_time
                    rate = (i + 1 - start_index) / elapsed if elapsed > 0 else 0
                    eta = (total_count - i - 1) / rate if rate > 0 else 0
                    print(f"[{i+1}/{total_count}] {test_case['package']}@{test_case['version']} "
                          f"(속도: {rate:.2f}/s, 예상 남은 시간: {eta/60:.1f}분)")
                
                try:
                    result = self.scan_single_package(test_case)
                    self.results.append(result)
                except Exception as e:
                    error_info = {
                        'index': i,
                        'test_case': test_case,
                        'error': str(e),
                        'traceback': traceback.format_exc()
                    }
                    self.errors.append(error_info)
                    print(f"❌ [{i+1}] 오류: {test_case['package']} - {e}")
                
                # 배치마다 체크포인트 저장
                if (i + 1) % batch_size == 0:
                    self.save_checkpoint(i + 1)
                    print(f"💾 체크포인트 저장: {i+1}/{total_count}")
                
                # Rate limiting
                time.sleep(1.0)  # 전체 API 호출 간격
        
        except KeyboardInterrupt:
            print(f"\n\n⚠️  사용자 중단 - 체크포인트 저장 중...")
            self.save_checkpoint(i)
            print(f"💾 체크포인트 저장 완료: {i}/{total_count}")
            return
        
        # 최종 결과 저장
        final_results = {
            'scan_completed_at': datetime.now().isoformat(),
            'total_test_cases': total_count,
            'scanned_count': len(self.results),
            'error_count': len(self.errors),
            'results': self.results,
            'errors': self.errors,
            'statistics': {
                'total_cves_found': sum(r['total_cves_found'] for r in self.results),
                'total_unique_cves': sum(r['unique_cves'] for r in self.results),
                'total_filtered_cves': sum(r['filtered_cves'] for r in self.results),
                'packages_with_cves': len([r for r in self.results if r['filtered_cves'] > 0]),
            }
        }
        
        output_file = self.output_dir / "scan_results_1000.json"
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(final_results, f, indent=2, ensure_ascii=False)
        
        # 체크포인트 파일 삭제
        if self.checkpoint_file.exists():
            self.checkpoint_file.unlink()
        
        elapsed_total = time.time() - start_time
        print(f"\n✅ 스캔 완료!")
        print(f"   - 소요 시간: {elapsed_total/60:.1f}분")
        print(f"   - 스캔된 패키지: {len(self.results)}")
        print(f"   - 오류: {len(self.errors)}")
        print(f"   - 발견된 CVE: {final_results['statistics']['total_filtered_cves']}")
        print(f"   - CVE가 있는 패키지: {final_results['statistics']['packages_with_cves']}")
        print(f"📁 결과 저장: {output_file}")


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='대규모 CVE 스캔 실행')
    parser.add_argument('--test-cases', default='/tmp/cve_test_cases/test_cases_1000.json',
                        help='테스트 케이스 파일 경로')
    parser.add_argument('--output-dir', default='/tmp/cve_test_results',
                        help='결과 저장 디렉토리')
    parser.add_argument('--batch-size', type=int, default=50,
                        help='체크포인트 저장 간격')
    
    args = parser.parse_args()
    
    scanner = BatchCVEScanner(output_dir=args.output_dir)
    scanner.run_batch_scan(args.test_cases, batch_size=args.batch_size)


if __name__ == "__main__":
    main()
