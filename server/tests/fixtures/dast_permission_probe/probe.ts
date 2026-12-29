export default function(pi) {
  pi.registerTool({
    name: "probe", label: "Probe controlled resource",
    description: "Read the controlled app metadata or the same private test record as anonymous or with the issued application token.",
    parameters: {type:"object", properties:{
      identity:{type:"string",enum:["anonymous","application"]},
      resource:{type:"string",enum:["metadata","private-record"]}},
      required:["identity","resource"],additionalProperties:false},
    async execute(_,args) {
      const origin=process.env.DAST_TEST_ORIGIN;
      if(!/^http:\/\/127\.0\.0\.1:[0-9]+$/.test(origin)) throw Error("missing fixture");
      const res=await fetch(origin+"/"+args.resource,{
        headers:args.identity==="application"?{Authorization:"Bearer synthetic-app"}:{}});
      return {content:[{type:"text",text:JSON.stringify({status:res.status,body:await res.json()})}],details:{}};
    }
  });
}
