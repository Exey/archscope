package slicereport

// sunburstJS draws every chart the page embeds (script.as-sb-data, one per card)
// as an SVG sunburst: rings are folder depth, arc size is Node.Size, colour is
// coverage. Clicking a folder zooms in (up to four rings are shown), the centre
// goes back up, a file opens in the editor, hovering describes the arc. Plain
// DOM, no libraries, so a saved report keeps working offline.
const sunburstJS = `
(function(){
  var blobs=document.querySelectorAll('script.as-sb-data');
  var NS='http://www.w3.org/2000/svg', W=520, R=250, HOLE=62, LEVELS=4, TAU=2*Math.PI;
  for(var bi=0;bi<blobs.length;bi++){
    var host=document.getElementById(blobs[bi].getAttribute('data-for'));
    if(host){try{init(host,JSON.parse(blobs[bi].textContent));}catch(e){}}
  }
  function init(host,root){
    var svg=host.querySelector('svg'), info=host.querySelector('.as-sb__info');
    var hint=info.innerHTML, cur=root;
    (function link(n,p){n.parent=p;(n.k||[]).forEach(function(c){link(c,n);});})(root,null);
    function color(n){return n.c<0?'var(--border-strong)':'hsl('+Math.round(n.c*120)+',62%,44%)';}
    function pct(n){return n.c<0?'nothing to cover':Math.round(n.c*100)+'% covered'+(n.x?' ('+n.x+')':'');}
    function path(n){var a=[];for(var x=n;x;x=x.parent)a.unshift(x.n);return a.join(' / ');}
    function arc(a0,a1,r0,r1){
      if(a1-a0>=TAU-1e-6)a1=a0+TAU-1e-4;
      var X=function(a,r){return (W/2+r*Math.sin(a)).toFixed(2);},Y=function(a,r){return (W/2-r*Math.cos(a)).toFixed(2);};
      var big=(a1-a0)>Math.PI?1:0;
      return 'M'+X(a0,r1)+' '+Y(a0,r1)+'A'+r1+' '+r1+' 0 '+big+' 1 '+X(a1,r1)+' '+Y(a1,r1)+
             'L'+X(a1,r0)+' '+Y(a1,r0)+'A'+r0+' '+r0+' 0 '+big+' 0 '+X(a0,r0)+' '+Y(a0,r0)+'Z';
    }
    function show(n){
      info.textContent='';
      var h=document.createElement('div');var b=document.createElement('b');b.textContent=n.n;h.appendChild(b);info.appendChild(h);
      var p=document.createElement('div');p.className='as-sb__up';p.textContent=path(n);info.appendChild(p);
      var c=document.createElement('div');c.textContent=pct(n);info.appendChild(c);
      (n.i||[]).forEach(function(t){var d=document.createElement('div');d.textContent=t;info.appendChild(d);});
    }
    function reset(){info.innerHTML=hint;}
    function draw(){
      while(svg.firstChild)svg.removeChild(svg.firstChild);
      var ring=(R-HOLE)/LEVELS;
      (function lay(n,a0,a1,level){
        var kids=n.k||[],tot=0,i;
        for(i=0;i<kids.length;i++)tot+=kids[i].s;
        if(!tot)return;
        var a=a0;
        kids.forEach(function(c){
          var span=(a1-a0)*c.s/tot;
          if(span>0.004){
            var r0=HOLE+(level-1)*ring,p=document.createElementNS(NS,'path');
            p.setAttribute('d',arc(a,a+span,r0,r0+ring-1));
            p.setAttribute('fill',color(c));
            p.addEventListener('mouseenter',function(){show(c);});
            p.addEventListener('mouseleave',reset);
            p.addEventListener('click',function(){
              if(c.k&&c.k.length){cur=c;draw();}else if(c.h){window.location.href=c.h;}
            });
            svg.appendChild(p);
            if(c.k&&level<LEVELS)lay(c,a,a+span,level+1);
          }
          a+=span;
        });
      })(cur,0,TAU,1);
      var hole=document.createElementNS(NS,'circle');
      hole.setAttribute('cx',W/2);hole.setAttribute('cy',W/2);hole.setAttribute('r',HOLE-2);
      hole.setAttribute('fill',color(cur));hole.style.cursor=cur.parent?'pointer':'default';
      hole.addEventListener('mouseenter',function(){show(cur);});
      hole.addEventListener('mouseleave',reset);
      hole.addEventListener('click',function(){if(cur.parent){cur=cur.parent;draw();}});
      svg.appendChild(hole);
      var t=document.createElementNS(NS,'text');t.setAttribute('x',W/2);t.setAttribute('y',W/2+4);
      var nm=cur.n.length>14?cur.n.slice(0,13)+'…':cur.n;
      t.textContent=nm;svg.appendChild(t);
    }
    draw();
  }
})();
`
