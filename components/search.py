from typing import List, Dict, Optional

def enhanced_search(data: List[Dict], query: str, filters: Dict) -> List[Dict]:
    """Enhanced search with filtering"""
    
    def text_matches(item: Dict, search_query: str) -> bool:
        if not search_query:
            return True
        
        searchable_text = " ".join([
            item.get("technique_id", ""),
            item.get("tactic", ""),
            item.get("name", ""),
            item.get("detailed_description", item.get("description", "")),
            " ".join(item.get("tags", [])),
            " ".join(item.get("attack_vectors", []))
        ]).lower()
        
        return all(part.strip().lower() in searchable_text 
                  for part in search_query.split())
    
    def filter_matches(item: Dict, filters: Dict) -> bool:
        if filters.get('tactics') and item.get('tactic') not in filters['tactics']:
            return False
        if filters.get('severities') and item.get('severity') not in filters['severities']:
            return False
        if filters.get('complexities') and item.get('attack_complexity') not in filters['complexities']:
            return False
        return True
    
    results = []
    for item in data:
        if text_matches(item, query) and filter_matches(item, filters):
            results.append(item)
    
    return results

def get_filter_options(data: List[Dict]) -> Dict:
    """Extract filter options from data"""
    return {
        'tactics': sorted({d.get("tactic", "") for d in data if d.get("tactic")}),
        'severities': sorted({d.get("severity", "") for d in data if d.get("severity")}),
        'complexities': sorted({d.get("attack_complexity", "") for d in data if d.get("attack_complexity")}),
        'platforms': sorted({p for d in data for p in d.get("platforms", [])})
    }